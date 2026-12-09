"""Phase 8 offline Wazuh alert-file importer.

Accepts alerts.json-style NDJSON, a single JSON alert, or a JSON array.
File imports are untrusted external data, not live/verified Wazuh telemetry.
No network calls, secrets, automatic case creation, or arbitrary file reads.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
from datetime import datetime, timezone
from ingestion_monitor import initialize as init_ingestion_monitor, record_run

MAX_BYTES = 1048576
MAX_ALERTS = 250
MAX_RECORD_BYTES = 32768
MAX_TEXT = 1000
MODES = {"file-import", "sample", "manager-readonly"}

SAMPLE_ALERTS = [
    {
        "timestamp": "2026-12-01T10:05:00Z", "id": "demo-0001",
        "rule": {"id": "5710", "level": 8, "description": "Simulated SSH authentication failure",
                 "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]}},
        "agent": {"id": "001", "name": "demo-linux"},
        "manager": {"name": "demo-manager"},
        "data": {"srcip": "192.0.2.80", "srcuser": "demo-admin"},
        "location": "/var/log/auth.log"
    },
    {
        "timestamp": "2026-12-01T10:05:14Z", "id": "demo-0002",
        "rule": {"id": "5710", "level": 8, "description": "Simulated SSH authentication failure",
                 "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]}},
        "agent": {"id": "001", "name": "demo-linux"},
        "manager": {"name": "demo-manager"},
        "data": {"srcip": "192.0.2.80", "srcuser": "demo-admin"},
        "location": "/var/log/auth.log"
    },
    {
        "timestamp": "2026-12-01T10:06:10Z", "id": "demo-0003",
        "rule": {"id": "5715", "level": 10, "description": "Simulated SSH authentication success after failures",
                 "mitre": {"id": ["T1078"], "tactic": ["Initial Access"]}},
        "agent": {"id": "001", "name": "demo-linux"},
        "manager": {"name": "demo-manager"},
        "data": {"srcip": "192.0.2.80", "srcuser": "demo-admin"},
        "location": "/var/log/auth.log"
    }
]


def initialize(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS imported_alerts (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       record_hash TEXT NOT NULL UNIQUE,
       alert_id TEXT NOT NULL DEFAULT '',
       alert_time TEXT NOT NULL,
       rule_id TEXT NOT NULL,
       rule_level INTEGER NOT NULL,
       description TEXT NOT NULL,
       agent_id TEXT NOT NULL DEFAULT '',
       agent_name TEXT NOT NULL DEFAULT '',
       manager_name TEXT NOT NULL DEFAULT '',
       source_ip TEXT NOT NULL DEFAULT '',
       username TEXT NOT NULL DEFAULT '',
       mitre_ids TEXT NOT NULL DEFAULT '[]',
       location TEXT NOT NULL DEFAULT '',
       origin TEXT NOT NULL,
       raw_json TEXT NOT NULL,
       imported_at TEXT NOT NULL
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS ix_imported_alerts_time ON imported_alerts(alert_time)")
    db.execute("CREATE INDEX IF NOT EXISTS ix_imported_alerts_ip ON imported_alerts(source_ip)")
    db.execute("""CREATE TABLE IF NOT EXISTS imported_alert_links (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id TEXT NOT NULL REFERENCES incidents(id),
        imported_alert_id INTEGER NOT NULL REFERENCES imported_alerts(id),
        justification TEXT NOT NULL,
        linked_at TEXT NOT NULL,
        actor TEXT NOT NULL DEFAULT 'Local analyst',
        UNIQUE(incident_id, imported_alert_id)
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS ix_imported_alert_links_incident ON imported_alert_links(incident_id)")
    db.execute("CREATE INDEX IF NOT EXISTS ix_imported_alert_links_alert ON imported_alert_links(imported_alert_id)")
    init_ingestion_monitor(db)


def parse_document(content: str) -> list[dict]:
    if not isinstance(content, str) or not content.strip():
        raise ValueError("Choose a nonempty Wazuh JSON or NDJSON file")
    if len(content.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Import file exceeds 1 MiB")
    try:
        obj = json.loads(content)
        records = obj if isinstance(obj, list) else [obj]
    except json.JSONDecodeError:
        records = []
        for line_no, line in enumerate(content.splitlines(), 1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_no}") from exc
    if not 1 <= len(records) <= MAX_ALERTS:
        raise ValueError(f"An import must contain 1–{MAX_ALERTS} alerts")
    if any(not isinstance(r, dict) for r in records):
        raise ValueError("Every imported alert must be a JSON object")
    return records


def _str(v, label, max_len=MAX_TEXT) -> str:
    if not isinstance(v, (str, int)) or isinstance(v, bool):
        raise ValueError(f"{label} must be text")
    s = str(v).strip()
    if len(s) > max_len:
        raise ValueError(f"{label} exceeds {max_len} characters")
    return s


def normalize(record: dict) -> dict:
    packed = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if len(packed.encode("utf-8")) > MAX_RECORD_BYTES:
        raise ValueError("A single alert exceeds 32 KiB")
    rule = record.get("rule")
    if not isinstance(rule, dict):
        raise ValueError("Alert is missing a rule object")
    rule_id = _str(rule.get("id", ""), "Rule ID", 80)
    if not rule_id:
        raise ValueError("Rule ID is required")
    level = rule.get("level")
    if type(level) is not int or not 0 <= level <= 16:
        raise ValueError("Rule level must be an integer from 0 to 16")
    desc = _str(rule.get("description", ""), "Rule description")
    if not desc:
        raise ValueError("Rule description is required")
    ts = _str(record.get("timestamp", record.get("@timestamp", "")), "Alert timestamp", 80)
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            raise ValueError()
    except ValueError as exc:
        raise ValueError("Alert timestamp must be ISO 8601 with a timezone") from exc
    agent = record.get("agent") or {}
    manager = record.get("manager") or {}
    data = record.get("data") or {}
    if any(not isinstance(v, dict) for v in (agent, manager, data)):
        raise ValueError("Agent, manager and data must be objects when present")
    source_ip = _str(data.get("srcip", record.get("srcip", "")), "Source IP", 50)
    if source_ip:
        try:
            ipaddress.ip_address(source_ip)
        except ValueError as exc:
            raise ValueError("Source IP is not a valid IPv4 or IPv6 address") from exc
    mitre = rule.get("mitre") or {}
    if not isinstance(mitre, dict):
        raise ValueError("MITRE mapping must be an object")
    ids = mitre.get("id", [])
    if isinstance(ids, str):
        ids = [ids]
    if not isinstance(ids, list) or len(ids) > 30:
        raise ValueError("MITRE ID mapping must be a list")
    ids = [_str(x, "MITRE ID", 30) for x in ids]
    if any(not re.fullmatch(r"T\d{4}(?:\.\d{3})?", x) for x in ids):
        raise ValueError("Invalid MITRE ATT&CK technique ID")
    return {
        "record_hash": hashlib.sha256(packed.encode("utf-8")).hexdigest(),
        "alert_id": _str(record.get("id", ""), "Alert ID", 120),
        "alert_time": dt.astimezone(timezone.utc).isoformat(timespec="seconds"),
        "rule_id": rule_id, "rule_level": level, "description": desc,
        "agent_id": _str(agent.get("id", ""), "Agent ID", 80),
        "agent_name": _str(agent.get("name", ""), "Agent name", 150),
        "manager_name": _str(manager.get("name", ""), "Manager name", 150),
        "source_ip": source_ip,
        "username": _str(data.get("srcuser", data.get("dstuser", "")), "Username", 150),
        "mitre_ids": json.dumps(ids), "location": _str(record.get("location", ""), "Location", 250),
        "raw_json": packed,
    }


def import_text(db: sqlite3.Connection, content: str, origin="file-import", source_name="") -> dict:
    if origin not in MODES:
        raise ValueError("Invalid import origin")
    validated = []
    for idx, record in enumerate(parse_document(content), 1):
        try:
            validated.append(normalize(record))
        except ValueError as exc:
            raise ValueError(f"Alert {idx}: {exc}") from exc
    inserted = 0
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for item in validated:
        result = db.execute("""INSERT OR IGNORE INTO imported_alerts (
          record_hash, alert_id, alert_time, rule_id, rule_level, description, agent_id,
          agent_name, manager_name, source_ip, username, mitre_ids, location,
          origin, raw_json, imported_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
          (item["record_hash"], item["alert_id"], item["alert_time"], item["rule_id"],
           item["rule_level"], item["description"], item["agent_id"], item["agent_name"],
           item["manager_name"], item["source_ip"], item["username"], item["mitre_ids"],
           item["location"], origin, item["raw_json"], timestamp))
        inserted += result.rowcount
    record = record_run(db, origin=origin, filename=source_name,
                        text=content, received=len(validated), imported=inserted,
                        duplicates=len(validated) - inserted)
    return {"received": len(validated), "imported": inserted,
            "duplicates": len(validated) - inserted, "origin": origin,
            "mode": "offline-import", "checkpoint": record}


def listing(db: sqlite3.Connection, ip: str = "") -> dict:
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError("Filter must be a valid IPv4 or IPv6 address") from exc
    condition = " WHERE source_ip=?" if ip else ""
    rows = db.execute(
        "SELECT id, alert_id, alert_time, rule_id, rule_level, description, agent_id, "
        "agent_name, manager_name, source_ip, username, mitre_ids, location, origin, "
        "imported_at FROM imported_alerts" + condition + " ORDER BY id DESC LIMIT 100",
        (ip,) if ip else ()
    ).fetchall()
    total = db.execute("SELECT COUNT(*) FROM imported_alerts" + condition,
                       (ip,) if ip else ()).fetchone()[0]
    return {"alerts": [dict(x) | {"mitre_ids": json.loads(x["mitre_ids"])} for x in rows],
            "total": total, "returned": len(rows), "mode": "offline-import",
            "notice": "Imported records are unverified file content; not live Wazuh telemetry"}


def sample_text() -> str:
    return json.dumps(SAMPLE_ALERTS, ensure_ascii=False)


def alert_detail(db: sqlite3.Connection, alert_id: int) -> dict | None:
    row = db.execute("SELECT * FROM imported_alerts WHERE id=?", (alert_id,)).fetchone()
    if row is None:
        return None
    item = dict(row)
    item["mitre_ids"] = json.loads(item["mitre_ids"])
    item["raw_alert"] = json.loads(item.pop("raw_json"))
    item["linked_incidents"] = [dict(r) for r in db.execute(
        """SELECT l.id AS link_id, l.incident_id, i.title, l.justification,
                  l.linked_at, l.actor
           FROM imported_alert_links l JOIN incidents i ON i.id=l.incident_id
           WHERE l.imported_alert_id=? ORDER BY l.id DESC""", (alert_id,))]
    item["provenance_note"] = "Locally imported unverified JSON; not a live authenticated Wazuh manager feed"
    return item


def linked_alerts(db: sqlite3.Connection, incident_id: str) -> list[dict]:
    rows = db.execute("""
        SELECT a.id, a.alert_id, a.alert_time, a.rule_id, a.rule_level,
               a.description, a.agent_name, a.source_ip, a.username,
               a.mitre_ids, a.origin, a.record_hash,
               l.id AS link_id, l.justification, l.linked_at, l.actor
        FROM imported_alert_links l
        JOIN imported_alerts a ON a.id=l.imported_alert_id
        WHERE l.incident_id=? ORDER BY l.id DESC""", (incident_id,)).fetchall()
    return [dict(r) | {"mitre_ids": json.loads(r["mitre_ids"])} for r in rows]


def link_alert(db: sqlite3.Connection, alert_id: int, incident_id: str,
               justification: str, actor: str = "Local analyst") -> dict:
    if not isinstance(justification, str) or not 10 <= len(justification.strip()) <= 1500:
        raise ValueError("Link justification must contain 10–1500 characters")
    if not isinstance(actor, str) or not 1 <= len(actor.strip()) <= 100:
        raise ValueError("Analyst name must contain 1–100 characters")
    incident = db.execute("SELECT id,status,title FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if incident is None:
        raise LookupError("Incident not found")
    if incident["status"] == "Closed":
        raise ValueError("Closed incidents must be reopened before linking an alert")
    alert = db.execute("SELECT id, rule_id, description, origin FROM imported_alerts WHERE id=?",
                       (alert_id,)).fetchone()
    if alert is None:
        raise LookupError("Imported alert not found")
    existing = db.execute("SELECT id FROM imported_alert_links WHERE incident_id=? AND imported_alert_id=?",
                          (incident_id, alert_id)).fetchone()
    if existing:
        raise ValueError("This alert is already linked to the selected incident")
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    cur = db.execute("""INSERT INTO imported_alert_links
        (incident_id, imported_alert_id, justification, linked_at, actor)
        VALUES (?,?,?,?,?)""",
        (incident_id, alert_id, justification.strip(), timestamp, actor.strip()))
    return {"id": cur.lastrowid, "incident_id": incident_id,
            "imported_alert_id": alert_id, "alert_rule": alert["rule_id"],
            "alert_description": alert["description"], "origin": alert["origin"],
            "justification": justification.strip(), "linked_at": timestamp, "actor": actor.strip()}
