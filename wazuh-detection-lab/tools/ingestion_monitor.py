"""Phase 8C: import-run journal, source checkpoints and deterministic alert correlation.

Everything remains local/offline. Checkpoints describe the last processed file;
they are NOT network polling cursors or Wazuh API checkpoints.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone, timedelta
import hashlib
import json
import re
import sqlite3

MAX_SOURCE = 120


def initialize(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS alert_import_runs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      source_key TEXT NOT NULL,
      origin TEXT NOT NULL,
      file_sha256 TEXT NOT NULL,
      received INTEGER NOT NULL,
      imported INTEGER NOT NULL,
      duplicates INTEGER NOT NULL,
      processed_at TEXT NOT NULL,
      last_alert_row_id INTEGER NOT NULL DEFAULT 0
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS alert_import_checkpoints (
      source_key TEXT PRIMARY KEY,
      last_import_run_id INTEGER NOT NULL REFERENCES alert_import_runs(id),
      last_file_sha256 TEXT NOT NULL,
      last_alert_row_id INTEGER NOT NULL,
      processed_at TEXT NOT NULL
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS ix_alert_runs_recent ON alert_import_runs(id DESC)")


def source_key(origin: str, filename: str = "") -> str:
    if origin == "sample":
        return "demo:built-in"
    if origin == "manager-readonly":
        return "indexer:read-only"
    if origin != "file-import":
        raise ValueError("Unknown alert source")
    if not isinstance(filename, str) or len(filename) > MAX_SOURCE:
        raise ValueError("Source filename must be at most 120 characters")
    # Only a label. No file access and no path usage in the backend.
    filename = filename.strip().replace("\\", "/").rsplit("/", 1)[-1]
    if not filename:
        filename = "unnamed-upload"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in filename):
        raise ValueError("Source filename contains control characters")
    return "file:" + filename


def record_run(db: sqlite3.Connection, *, origin: str, filename: str,
               text: str, received: int, imported: int, duplicates: int) -> dict:
    key = source_key(origin, filename)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    last_id = db.execute("SELECT COALESCE(MAX(id),0) FROM imported_alerts").fetchone()[0]
    cursor = db.execute("""INSERT INTO alert_import_runs
        (source_key,origin,file_sha256,received,imported,duplicates,processed_at,last_alert_row_id)
        VALUES (?,?,?,?,?,?,?,?)""",
        (key,origin,digest,received,imported,duplicates,timestamp,last_id))
    db.execute("""INSERT INTO alert_import_checkpoints
        (source_key,last_import_run_id,last_file_sha256,last_alert_row_id,processed_at)
        VALUES (?,?,?,?,?)
        ON CONFLICT(source_key) DO UPDATE SET
          last_import_run_id=excluded.last_import_run_id,
          last_file_sha256=excluded.last_file_sha256,
          last_alert_row_id=excluded.last_alert_row_id,
          processed_at=excluded.processed_at""",
        (key,cursor.lastrowid,digest,last_id,timestamp))
    return {"run_id": cursor.lastrowid, "source_key": key,
            "last_alert_row_id": last_id, "file_sha256": digest}


def history(db: sqlite3.Connection) -> dict:
    runs = [dict(row) for row in db.execute(
        "SELECT * FROM alert_import_runs ORDER BY id DESC LIMIT 50")]
    checkpoints = [dict(row) for row in db.execute(
        "SELECT * FROM alert_import_checkpoints ORDER BY processed_at DESC, source_key")]
    return {"runs": runs, "checkpoints": checkpoints,
            "run_count": db.execute("SELECT COUNT(*) FROM alert_import_runs").fetchone()[0],
            "note": "Checkpoints track processed offline files, not remote collection offsets"}


def correlation(db: sqlite3.Connection, ip: str = "") -> dict:
    # Same-IP grouping with a bounded per-group timeline; no inferred malicious verdict.
    import ipaddress
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError("Correlation filter requires a valid IP address") from exc
    rows = db.execute(
        """SELECT id,alert_time,rule_id,rule_level,description,agent_name,source_ip,
                  username,origin FROM imported_alerts
           WHERE source_ip<>'' """ + ("AND source_ip=? " if ip else "") +
        "ORDER BY alert_time, id", (ip,) if ip else ()).fetchall()
    grouped = defaultdict(list)
    for row in rows:
        grouped[row["source_ip"]].append(dict(row))
    links = defaultdict(set)
    for row in db.execute("""SELECT a.source_ip,l.incident_id
         FROM imported_alert_links l JOIN imported_alerts a ON a.id=l.imported_alert_id
         WHERE a.source_ip<>''"""):
        links[row["source_ip"]].add(row["incident_id"])
    groups = []
    for address, events in grouped.items():
        groups.append({
            "source_ip": address, "total_alerts": len(events),
            "max_rule_level": max(e["rule_level"] for e in events),
            "accounts": sorted({e["username"] for e in events if e["username"]}),
            "agents": sorted({e["agent_name"] for e in events if e["agent_name"]}),
            "linked_incidents": sorted(links[address]),
            "first_seen": events[0]["alert_time"], "last_seen": events[-1]["alert_time"],
            "alerts": events[-100:],
            "truncated": len(events)>100,
            "rule_ids": sorted({e["rule_id"] for e in events}),
            "origins": sorted({e["origin"] for e in events}),
        })
    groups.sort(key=lambda x: (-x["total_alerts"], -x["max_rule_level"], x["source_ip"]))
    return {"groups": groups[:40], "total_groups": len(groups),
            "mode": "offline-import", "correlation_basis": "Exact source IP only",
            "limitations": "Unverified imported or demo records; shared IP does not prove attribution or attack sequence. No automatic incident creation."}
