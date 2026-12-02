"""Phase 10 offline SOC analyst review queue and auditable manual escalation.

Never automatically creates/updates cases, escalates findings or claims unverified
imported alerts are live Wazuh detections. Stable finding IDs are deterministic
hashes of the rule ID and the ordered supporting imported alert IDs.
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
import sqlite3
import uuid

from detection_engineering import overview

VERDICTS = {"True positive", "False positive", "Inconclusive"}
MAX_REASON = 1500


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def initialize(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS analyst_reviews (
      finding_key TEXT PRIMARY KEY,
      rule_id TEXT NOT NULL,
      alert_ids_json TEXT NOT NULL,
      verdict TEXT NOT NULL,
      reason TEXT NOT NULL,
      analyst TEXT NOT NULL,
      reviewed_at TEXT NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS analyst_review_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      finding_key TEXT NOT NULL,
      verdict TEXT NOT NULL,
      reason TEXT NOT NULL,
      analyst TEXT NOT NULL,
      reviewed_at TEXT NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS detection_rule_changes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      rule_id TEXT NOT NULL,
      changes_json TEXT NOT NULL,
      actor TEXT NOT NULL,
      changed_at TEXT NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS finding_escalations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      finding_key TEXT NOT NULL,
      incident_id TEXT NOT NULL REFERENCES incidents(id),
      explanation TEXT NOT NULL,
      analyst TEXT NOT NULL,
      escalated_at TEXT NOT NULL,
      UNIQUE(finding_key, incident_id)
    )""")


def finding_key(finding: dict) -> str:
    basis = json.dumps([finding["rule_id"], sorted(finding["alert_ids"])], separators=(",", ":"))
    return "FD-" + sha256(basis.encode("utf-8")).hexdigest()[:20]


def findings(db: sqlite3.Connection) -> list[dict]:
    source = overview(db)["findings"]
    review_rows = {r["finding_key"]: dict(r) for r in db.execute("SELECT * FROM analyst_reviews")}
    escalation_rows = {}
    for r in db.execute("SELECT finding_key,incident_id FROM finding_escalations ORDER BY id"):
        escalation_rows.setdefault(r["finding_key"], []).append(r["incident_id"])
    output = []
    for finding in source:
        key = finding_key(finding)
        review = review_rows.get(key)
        output.append(dict(finding) | {
            "finding_key": key,
            "review_status": "Reviewed" if review else "Pending review",
            "verdict": review["verdict"] if review else None,
            "reason": review["reason"] if review else "",
            "reviewed_by": review["analyst"] if review else "",
            "reviewed_at": review["reviewed_at"] if review else None,
            "escalated_incidents": escalation_rows.get(key, []),
        })
    return output


def _finding(db: sqlite3.Connection, key: str) -> dict:
    return next((f for f in findings(db) if f["finding_key"] == key), None)


def _reason(value: str, label: str = "Reason") -> str:
    if not isinstance(value, str) or not 10 <= len(value.strip()) <= MAX_REASON:
        raise ValueError(label + " must be 10–1500 characters")
    return value.strip()


def _analyst(value: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 100:
        raise ValueError("Analyst must be 1–100 characters")
    return value.strip()


def review(db: sqlite3.Connection, key: str, payload: dict) -> dict:
    if not isinstance(payload, dict) or set(payload) != {"verdict", "reason", "analyst"}:
        raise ValueError("Provide verdict, reason and analyst")
    verdict = payload["verdict"]
    if verdict not in VERDICTS:
        raise ValueError("Choose True positive, False positive or Inconclusive")
    reason = _reason(payload["reason"], "Review reason")
    actor = _analyst(payload["analyst"])
    finding = _finding(db, key)
    if not finding:
        raise LookupError("Active finding not found; rule settings may have changed")
    timestamp = now()
    ids = json.dumps(finding["alert_ids"])
    db.execute("""INSERT INTO analyst_reviews
        (finding_key,rule_id,alert_ids_json,verdict,reason,analyst,reviewed_at)
        VALUES (?,?,?,?,?,?,?)
        ON CONFLICT(finding_key) DO UPDATE SET verdict=excluded.verdict,
          reason=excluded.reason,analyst=excluded.analyst,reviewed_at=excluded.reviewed_at""",
        (key, finding["rule_id"], ids, verdict, reason, actor, timestamp))
    db.execute("""INSERT INTO analyst_review_history
        (finding_key,verdict,reason,analyst,reviewed_at) VALUES (?,?,?,?,?)""",
        (key, verdict, reason, actor, timestamp))
    return {"finding_key": key, "verdict": verdict, "reason": reason,
            "analyst": actor, "reviewed_at": timestamp}


def rule_change(db: sqlite3.Connection, rule_id: str, before: dict, after: dict,
                actor: str = "Local analyst") -> None:
    diff = {key: {"before": before[key], "after": after[key]} for key in before
            if key in after and before[key] != after[key]}
    if diff:
        db.execute("""INSERT INTO detection_rule_changes
           (rule_id,changes_json,actor,changed_at) VALUES (?,?,?,?)""",
           (rule_id, json.dumps(diff, sort_keys=True), _analyst(actor), now()))


def escalate(db: sqlite3.Connection, key: str, payload: dict) -> dict:
    if not isinstance(payload, dict) or set(payload) != {"mode", "incident_id", "explanation", "analyst"}:
        raise ValueError("Provide mode, incident_id, explanation and analyst")
    mode = payload["mode"]
    if mode not in ("existing", "new"):
        raise ValueError("Mode must be existing or new")
    actor = _analyst(payload["analyst"])
    reason = _reason(payload["explanation"], "Escalation explanation")
    finding = _finding(db, key)
    if finding is None:
        raise LookupError("Active finding not found")
    # Explicit review is essential; do not escalate an unreviewed/FP finding.
    if finding["verdict"] not in ("True positive", "Inconclusive"):
        raise ValueError("Review as True positive or Inconclusive before escalation")
    if mode == "existing":
        incident_id = payload["incident_id"]
        if not isinstance(incident_id, str) or not incident_id.startswith("INC-"):
            raise ValueError("Choose a valid incident")
        inc = db.execute("SELECT status FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if inc is None:
            raise LookupError("Incident not found")
        if inc["status"] == "Closed":
            raise ValueError("Closed incidents must be reopened before escalation")
    else:
        if payload["incident_id"] not in ("", None):
            raise ValueError("New incident mode must not specify an incident ID")
        unique = uuid.uuid4().hex[:12].upper()
        incident_id = "INC-DE-" + unique
        case_id = "DE-" + unique
        timestamp = now()
        db.execute("""INSERT INTO incidents
          (id,case_id,title,severity,status,assignee,summary,created_at,updated_at,priority)
          VALUES (?,?,?,?,'New',?,?,?, ?,?)""",
          (incident_id,case_id,
           ("Detection review " + finding["rule_id"] + ": " + finding["rule_title"])[:180],
           finding["severity"], actor,
           "Manually escalated offline finding (" + key + "). Imported source data is unverified. " + reason,
           timestamp,timestamp,finding["priority"]))
    if db.execute("SELECT 1 FROM finding_escalations WHERE finding_key=? AND incident_id=?",
                  (key,incident_id)).fetchone():
        raise ValueError("This finding is already escalated to that incident")
    timestamp = now()
    db.execute("""INSERT INTO finding_escalations
      (finding_key,incident_id,explanation,analyst,escalated_at) VALUES (?,?,?,?,?)""",
      (key,incident_id,reason,actor,timestamp))
    # Link supporting imported alerts to the incident, avoiding duplicates.
    for alert_id in finding["alert_ids"]:
        db.execute("""INSERT OR IGNORE INTO imported_alert_links
           (incident_id,imported_alert_id,justification,linked_at,actor)
           VALUES (?,?,?,?,?)""",
           (incident_id,alert_id,"Finding "+key+": "+reason,timestamp,actor))
    db.execute("""INSERT INTO activity (incident_id,action,detail,actor,recorded_at)
      VALUES (?,'Detection escalated',?,?,?)""",
      (incident_id,"Finding "+key+" ("+finding["rule_id"]+"); imported alert IDs "+
       ",".join(map(str, finding["alert_ids"]))+". Reason: "+reason,actor,timestamp))
    db.execute("UPDATE incidents SET updated_at=? WHERE id=?", (timestamp,incident_id))
    return {"finding_key":key,"incident_id":incident_id,"mode":mode,
            "supporting_alert_ids":finding["alert_ids"],"analyst":actor,
            "explanation":reason,"escalated_at":timestamp}


def dashboard(db: sqlite3.Connection) -> dict:
    active = findings(db)
    reviewed = sum(f["review_status"] == "Reviewed" for f in active)
    verdict_counts = {v: sum(f["verdict"] == v for f in active) for v in sorted(VERDICTS)}
    history = [dict(r) for r in db.execute(
        "SELECT * FROM analyst_review_history ORDER BY id DESC LIMIT 50")]
    changes = []
    for row in db.execute("SELECT * FROM detection_rule_changes ORDER BY id DESC LIMIT 50"):
        change = dict(row)
        change["changes"] = json.loads(change.pop("changes_json"))
        changes.append(change)
    escalation_count = db.execute("SELECT COUNT(*) FROM finding_escalations").fetchone()[0]
    return {"mode":"offline-analyst-workflow", "findings":active,
            "summary":{"active_findings":len(active),"reviewed":reviewed,
                       "pending":len(active)-reviewed,
                       "review_coverage_percent":round(100*reviewed/len(active),1) if active else None,
                       "verdict_counts":verdict_counts,
                       "total_manual_escalations":escalation_count},
            "review_history":history,"rule_change_history":changes,
            "limitations":"Only current offline rule matches appear in the queue. Prior decisions remain in review history when thresholds change. Verdicts reflect analyst-labelled lab records, not production detector precision or confirmed threats."}
