"""Phase 9: explainable, read-only offline detection engineering.

Rules operate on UNVERIFIED imported alerts. Findings are recommendations only.
The labelled evaluation fixture measures fixture performance, not real SOC accuracy.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import json
import sqlite3

RULE_TYPES = {"failure_burst", "success_after_failures", "high_rule_level"}
PRIORITIES = {"P1", "P2", "P3", "P4"}
SEVERITIES = {"Critical", "High", "Medium", "Low"}
DEFAULT_RULES = (
    ("DE-001", "Repeated authentication failures", "failure_burst", 3, 300, 8,
     "Medium", "P3", "At least three authentication failures within five minutes"),
    ("DE-002", "Login success after failures", "success_after_failures", 1, 300, 10,
     "High", "P2", "A successful authentication follows one or more failures"),
    ("DE-003", "High-level Wazuh alert", "high_rule_level", 1, 0, 12,
     "High", "P2", "An imported alert has a Wazuh rule level of 12 or higher"),
)


def initialize(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS detection_rules (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      rule_type TEXT NOT NULL,
      minimum_events INTEGER NOT NULL,
      window_seconds INTEGER NOT NULL,
      minimum_level INTEGER NOT NULL,
      suggested_severity TEXT NOT NULL,
      suggested_priority TEXT NOT NULL,
      explanation TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1
    )""")
    for rule in DEFAULT_RULES:
        db.execute("""INSERT OR IGNORE INTO detection_rules
            (id,title,rule_type,minimum_events,window_seconds,minimum_level,
             suggested_severity,suggested_priority,explanation,enabled)
             VALUES (?,?,?,?,?,?,?,?,?,1)""", rule)


def rules(db: sqlite3.Connection) -> list[dict]:
    return [dict(r) | {"enabled": bool(r["enabled"])} for r in db.execute(
        "SELECT * FROM detection_rules ORDER BY id")]


def update_rule(db: sqlite3.Connection, rule_id: str, payload: dict) -> dict:
    if not isinstance(payload, dict) or not payload or (
        set(payload) - {"enabled", "minimum_events", "window_seconds",
                        "minimum_level", "suggested_severity", "suggested_priority"}
    ):
        raise ValueError("Only rule thresholds, enabled flag and recommendations can be changed")
    row = db.execute("SELECT * FROM detection_rules WHERE id=?", (rule_id,)).fetchone()
    if row is None:
        raise LookupError("Detection rule not found")
    changes = {}
    for key, value in payload.items():
        if key == "enabled":
            if type(value) is not bool:
                raise ValueError("Enabled must be true or false")
            changes[key] = int(value)
        elif key in {"minimum_events", "window_seconds", "minimum_level"}:
            if type(value) is not int:
                raise ValueError(key + " must be an integer")
            lower, upper = (1, 100) if key == "minimum_events" else (
                (1, 86400) if key == "window_seconds" else (0, 16))
            if not lower <= value <= upper:
                raise ValueError(f"{key} must be between {lower} and {upper}")
            changes[key] = value
        elif key == "suggested_severity":
            if value not in SEVERITIES:
                raise ValueError("Invalid suggested severity")
            changes[key] = value
        elif key == "suggested_priority":
            if value not in PRIORITIES:
                raise ValueError("Invalid suggested priority")
            changes[key] = value
    merged = dict(row) | changes
    if merged["rule_type"] in {"failure_burst", "success_after_failures"} and merged["window_seconds"] <= 0:
        raise ValueError("Correlation window must be positive")
    db.execute("UPDATE detection_rules SET " + ", ".join(k + "=?" for k in changes) +
               " WHERE id=?", (*changes.values(), rule_id))
    return next(x for x in rules(db) if x["id"] == rule_id)


def _outcome(alert: dict) -> str:
    try:
        raw = json.loads(alert.get("raw_json") or "{}")
    except (TypeError, json.JSONDecodeError):
        raw = {}
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    # Prefer explicit event outcome when present, then fallback to descriptive
    # rules for the Wazuh-like SSH sample. This is a heuristic, not attribution.
    outcome = str(data.get("outcome", raw.get("outcome", ""))).lower()
    if outcome in ("success", "failure"):
        return outcome
    desc = alert["description"].lower()
    # Descriptions such as "login success after failures" contain both words.
    # Explicit successful outcomes must take precedence over contextual failures.
    if any(w in desc for w in ("success", "accepted password", "login accepted")):
        return "success"
    if any(w in desc for w in ("failed", "failure", "invalid password", "authentication failed")):
        return "failure"
    return "unknown"


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _evaluate(alerts: list[dict], enabled_rules: list[dict]) -> list[dict]:
    findings = []
    groups = defaultdict(list)
    for alert in alerts:
        if alert.get("source_ip"):
            # Distinguish same IPs from different import origins, agents and users.
            key = (alert["source_ip"], alert.get("username", ""),
                   alert.get("agent_name", ""), alert.get("origin", ""))
            groups[key].append(alert)
    for group in groups.values():
        group.sort(key=lambda a: (_time(a["alert_time"]), a["id"]))
    for rule in enabled_rules:
        typ = rule["rule_type"]
        if typ == "high_rule_level":
            for alert in alerts:
                if alert["rule_level"] >= rule["minimum_level"]:
                    findings.append(_finding(rule, [alert],
                       f"Wazuh level {alert['rule_level']} reached threshold {rule['minimum_level']}"))
            continue
        for group in groups.values():
            if typ == "failure_burst":
                failures = [a for a in group if _outcome(a) == "failure"]
                for i, end in enumerate(failures):
                    start_time = _time(end["alert_time"]) - timedelta(seconds=rule["window_seconds"])
                    matched = [a for a in failures[:i+1] if _time(a["alert_time"]) >= start_time]
                    if len(matched) >= rule["minimum_events"]:
                        findings.append(_finding(rule, matched,
                            f"{len(matched)} failures in {rule['window_seconds']} seconds"))
                        break  # one finding per identity per rule; no alert explosion
            elif typ == "success_after_failures":
                for i, end in enumerate(group):
                    if _outcome(end) != "success":
                        continue
                    cutoff = _time(end["alert_time"]) - timedelta(seconds=rule["window_seconds"])
                    matched = [a for a in group[:i] if _outcome(a) == "failure" and
                               _time(a["alert_time"]) >= cutoff]
                    if len(matched) >= rule["minimum_events"]:
                        findings.append(_finding(rule, matched + [end],
                           f"{len(matched)} failures before successful login in {rule['window_seconds']} seconds"))
                        break
    findings.sort(key=lambda x: (x["priority"], x["rule_id"], x["source_ip"], x["alert_ids"]))
    return findings[:500]


def _finding(rule: dict, events: list[dict], reason: str) -> dict:
    last = events[-1]
    return {
        "rule_id": rule["id"], "rule_title": rule["title"],
        "source_ip": last.get("source_ip", ""), "account": last.get("username", ""),
        "agent": last.get("agent_name", ""), "origin": last.get("origin", ""),
        "event_time": last["alert_time"], "alert_ids": [a["id"] for a in events],
        "severity": rule["suggested_severity"], "priority": rule["suggested_priority"],
        "explanation": reason, "advisory_only": True
    }


def imported_alerts(db: sqlite3.Connection) -> list[dict]:
    return [dict(r) for r in db.execute("""SELECT id,alert_time,rule_id,rule_level,
        description,agent_name,source_ip,username,origin,raw_json
        FROM imported_alerts ORDER BY alert_time,id LIMIT 10000""")]


def overview(db: sqlite3.Connection) -> dict:
    enabled = [r for r in rules(db) if r["enabled"]]
    rows = imported_alerts(db)
    findings = _evaluate(rows, enabled)
    return {
        "mode": "offline-import", "read_only": True,
        "evaluated_alerts": len(rows), "findings": findings, "rules": rules(db),
        "summary": {
            "findings": len(findings),
            "rules_enabled": len(enabled),
            "unique_source_ips": len({f["source_ip"] for f in findings if f["source_ip"]}),
            "suggested_priorities": {p: sum(f["priority"] == p for f in findings) for p in ("P1","P2","P3","P4")}
        },
        "limitations": "Heuristic recommendations from unverified imported alerts; no automatic incident edits, notifications or response actions. Evaluation is limited to the first 10,000 imported alerts."
    }


def benchmark(db: sqlite3.Connection) -> dict:
    # Explicit labelled fixture cases (NOT statistical claims about live traffic).
    def e(n, sec, desc, outcome, ip, user="fixture", level=8):
        return {"id":n, "alert_time":f"2026-01-01T00:00:{sec:02d}+00:00",
                "rule_id":"fixture", "rule_level":level, "description":desc,
                "source_ip":ip, "username":user, "agent_name":"fixture",
                "origin":"benchmark", "raw_json":json.dumps({"data":{"outcome":outcome}})}
    cases = [
        ("Benign isolated failure", False, [e(1,0,"Authentication failure","failure","192.0.2.11")]),
        ("Benign normal login", False, [e(2,0,"Authentication success","success","192.0.2.12")]),
        ("Benign routine high-level alert", False, [e(3,0,"Admin notice","unknown","192.0.2.13",level=12)]),
        ("Suspicious password guessing", True, [e(4,0,"Failure","failure","192.0.2.14"),e(5,8,"Failure","failure","192.0.2.14"),e(6,16,"Failure","failure","192.0.2.14")]),
        ("Suspicious success after failures", True, [e(7,0,"Failure","failure","192.0.2.15"),e(8,9,"Success","success","192.0.2.15")]),
        ("Suspicious high-level detection", True, [e(9,0,"Critical rule","unknown","192.0.2.16",level=14)]),
    ]
    enabled = [r for r in rules(db) if r["enabled"]]
    details = []
    tp=fp=tn=fn=0
    for title, malicious, alerts in cases:
        matched = _evaluate(alerts, enabled)
        predicted = bool(matched)
        tp += int(malicious and predicted)
        fp += int(not malicious and predicted)
        tn += int(not malicious and not predicted)
        fn += int(malicious and not predicted)
        details.append({"scenario":title, "expected_suspicious":malicious,
                        "flagged":predicted,"rule_ids":[f["rule_id"] for f in matched]})
    return {"mode":"labelled-demo-fixture","total":len(cases),
            "true_positives":tp,"false_positives":fp,
            "true_negatives":tn,"false_negatives":fn,
            "precision":round(tp/(tp+fp),3) if tp+fp else None,
            "recall":round(tp/(tp+fn),3) if tp+fn else None,
            "scenarios":details,
            "warning":"Six curated synthetic cases only. False-positive figures are fixture results, not production false-positive rates or real-world detection accuracy."}
