"""Phase 7: reproducible offline SOC investigation over synthetic lab events.

No external reputation lookup or live Wazuh connection is performed.
The ground-truth case labels are LAB-ONLY and are not inferred from a real SIEM.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
import ipaddress
import json
import sqlite3

MITRE = {
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1078": ("Valid Accounts", "Initial Access / Persistence / Privilege Escalation / Defense Evasion"),
    "T1621": ("Multi-Factor Authentication Request Generation", "Credential Access"),
}


def initialize(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id TEXT NOT NULL REFERENCES incidents(id),
        verdict TEXT NOT NULL,
        narrative TEXT NOT NULL,
        evidence_refs TEXT NOT NULL DEFAULT '[]',
        analyst TEXT NOT NULL DEFAULT 'Local analyst',
        created_at TEXT NOT NULL
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS ix_findings_case ON findings(incident_id, id)")


def list_findings(db: sqlite3.Connection, incident_id: str) -> list[dict]:
    return [dict(r) | {"evidence_refs": json.loads(r["evidence_refs"])} for r in db.execute(
        "SELECT * FROM findings WHERE incident_id=? ORDER BY id DESC", (incident_id,)
    )]


def save_finding(db: sqlite3.Connection, incident_id: str, body: dict) -> dict:
    if not isinstance(body, dict) or set(body) - {"verdict", "narrative", "evidence_refs", "analyst"}:
        raise ValueError("Unsupported finding fields")
    verdict = body.get("verdict")
    if verdict not in {"Confirmed malicious", "Benign", "Inconclusive"}:
        raise ValueError("Choose Confirmed malicious, Benign or Inconclusive")
    narrative = body.get("narrative")
    analyst = body.get("analyst", "Local analyst")
    if not isinstance(narrative, str) or not 10 <= len(narrative.strip()) <= 4000:
        raise ValueError("Finding narrative must contain 10–4000 characters")
    if not isinstance(analyst, str) or not 1 <= len(analyst.strip()) <= 100:
        raise ValueError("Analyst must contain 1–100 characters")
    refs = body.get("evidence_refs", [])
    if not isinstance(refs, list) or len(refs) > 30 or any(type(x) is not int or x <= 0 for x in refs):
        raise ValueError("Evidence references must be a list of up to 30 evidence IDs")
    refs = list(dict.fromkeys(refs))
    if refs:
        found = {r[0] for r in db.execute(
            "SELECT id FROM evidence WHERE incident_id=? AND id IN (" +
            ",".join("?" for _ in refs) + ")", (incident_id, *refs))}
        if found != set(refs):
            raise ValueError("Evidence references must belong to this incident")
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    cur = db.execute(
        "INSERT INTO findings (incident_id, verdict, narrative, evidence_refs, analyst, created_at) VALUES (?,?,?,?,?,?)",
        (incident_id, verdict, narrative.strip(), json.dumps(refs), analyst.strip(), timestamp))
    return {"id": cur.lastrowid, "incident_id": incident_id, "verdict": verdict,
            "narrative": narrative.strip(), "evidence_refs": refs, "analyst": analyst.strip(),
            "created_at": timestamp}


def build_investigation(results_path, case_id: str, focus_ip: str = "") -> dict:
    if focus_ip:
        try:
            ipaddress.ip_address(focus_ip)
        except ValueError as exc:
            raise ValueError("Filter must be a valid IPv4 or IPv6 address") from exc
    if not results_path.exists():
        raise FileNotFoundError("Generate simulation results with tools/lab.py")
    data = json.loads(results_path.read_text(encoding="utf-8"))
    case = next((c for c in data.get("versions", {}).get("v2", {}).get("cases", [])
                 if c.get("id") == case_id), None)
    if case is None:
        raise ValueError("Simulation case not found")
    all_events = data.get("event_records", [])
    case_events = [e for e in all_events if e.get("case") == case_id]
    ips = Counter(e.get("source", {}).get("ip", "") for e in case_events if e.get("source", {}).get("ip"))
    related = [e for e in all_events if e.get("source", {}).get("ip") == focus_ip] if focus_ip else case_events
    related.sort(key=lambda e: (e.get("@timestamp", ""), e.get("event", {}).get("id", "")))
    alerts = case.get("alerts", [])
    relevant_alerts = [a for a in alerts if not focus_ip or a.get("ip") == focus_ip]
    alerts_by_event = defaultdict(list)
    for a in relevant_alerts:
        alerts_by_event[a.get("event_id")].append({
            "rule": a.get("rule"), "level": a.get("level"),
            "description": a.get("desc"), "mitre": a.get("mitre", [])})
    timeline = []
    for e in related[:500]:
        evt = e.get("event", {})
        src = e.get("source", {})
        geo = src.get("geo", {})
        timeline.append({
            "timestamp": e.get("@timestamp", ""),
            "event_id": evt.get("id", ""), "case": e.get("case", ""),
            "user": e.get("user", {}).get("name", ""),
            "source_ip": src.get("ip", ""), "action": evt.get("action", ""),
            "outcome": evt.get("outcome", ""),
            "country": geo.get("country_iso_code", ""), "city": geo.get("city", ""),
            "device": e.get("user_agent", {}).get("name", ""),
            "alerts": alerts_by_event.get(evt.get("id"), []) if e.get("case") == case_id else [],
        })
    techniques = []
    technique_ids = sorted(set(case.get("tech", [])) | {
        t for a in relevant_alerts for t in a.get("mitre", [])})
    for code in technique_ids:
        title, tactic = MITRE.get(code, ("Unmapped technique", "Unmapped"))
        techniques.append({"id": code, "name": title, "tactic": tactic,
                           "reference": "https://attack.mitre.org/techniques/" + code.replace(".", "/") + "/",
                           "mapping_source": "Lab scenario and rule metadata"})
    by_ip = []
    for ip, count in ips.most_common():
        related_ips = [e for e in all_events if e.get("source", {}).get("ip") == ip]
        by_ip.append({"ip": ip, "case_events": count,
                      "all_lab_events": len(related_ips),
                      "related_cases": sorted({e.get("case") for e in related_ips}),
                      "users": sorted({e.get("user", {}).get("name") for e in related_ips}),
                      "outcomes": dict(Counter(e.get("event", {}).get("outcome") for e in related_ips)),
                      "first_seen": min(e.get("@timestamp", "") for e in related_ips),
                      "last_seen": max(e.get("@timestamp", "") for e in related_ips)})
    return {
        "mode": "offline-simulation", "case_id": case_id, "title": case.get("name", ""),
        "scenario_description": case.get("desc", ""), "simulated_ground_truth_malicious": bool(case.get("malicious")),
        "focus_ip": focus_ip, "total_case_events": len(case_events), "total_lab_events": len(all_events),
        "returned_events": len(timeline), "truncated": len(related) > 500,
        "source_ips": by_ip, "timeline": timeline,
        "techniques": techniques,
        "correlation": {
            "basis": "Exact matching source IP across all synthetic lab events",
            "matched_events": len(related), "distinct_accounts": len({
                e.get("user", {}).get("name") for e in related}),
            "related_cases": sorted({e.get("case") for e in related}),
            "failures": sum(e.get("event", {}).get("outcome") == "failure" for e in related),
            "successes": sum(e.get("event", {}).get("outcome") == "success" for e in related),
            "mfa_denied": sum(e.get("event", {}).get("outcome") == "denied" for e in related),
            "mfa_approved": sum(e.get("event", {}).get("outcome") == "approved" for e in related),
        },
        "limitations": "Offline synthetic lab events only; no live reputation data, external enrichment or independent confirmation. Scenario ground truth is a test label.",
    }
