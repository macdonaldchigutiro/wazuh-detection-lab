"""Local-only SQLite incident management for the Wazuh SOC simulation.

Run from any directory: python -X utf8 tools/case_server.py
Only binds to 127.0.0.1; no authentication and NOT suitable for public hosting.
"""
from __future__ import annotations

import csv
from contextlib import contextmanager
import io
import json
import re
import sqlite3
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from report_view import render_report
from notification_centre import initialize as init_notification_centre, listing as notification_listing, set_state as change_notification_state
from triage_store import initialize as init_triage_store, get_note as get_lab_triage, save as save_lab_triage
from wazuh_collector_state import initialize as init_collector_state
from detection_engineering import initialize as init_detection_rules, rules as detection_rules, update_rule as edit_detection_rule, overview as detection_overview, benchmark as detection_benchmark
from analyst_workflow import initialize as init_analyst_workflow, dashboard as analyst_dashboard, review as analyst_review, escalate as analyst_escalate, rule_change as audit_rule_change
from ingestion_monitor import history as ingestion_history, correlation as ingestion_correlation
from manager_readiness import status as manager_readiness_status
from alert_import import initialize as init_alert_import, import_text as import_alert_text, listing as imported_alert_listing, sample_text as alert_sample_text, alert_detail, linked_alerts, link_alert
from investigation import initialize as init_investigation, list_findings, save_finding, build_investigation
from evidence_store import initialize as init_evidence, prepare as prepare_evidence, register as register_evidence, list_for_case as list_evidence, get_record as get_evidence, public_record as evidence_public, verify as verify_evidence

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "data" / "incidents.sqlite3"
RESULTS = ROOT / "data" / "results.json"
HTML = ROOT / "dashboard" / "case_manager.html"
SOC_HTML = ROOT / "dashboard" / "index.html"
PORT = 8765
STATUSES = {"New", "Open", "Triaged", "Investigating", "Contained", "Resolved", "Closed"}
PRIORITIES = {"P1", "P2", "P3", "P4"}
TRANSITIONS = {
    "New": {"Triaged"},
    "Open": {"Triaged"},  # Legacy status: keep saved cases intact
    "Triaged": {"Investigating"},
    "Investigating": {"Contained"},
    "Contained": {"Resolved"},
    "Resolved": {"Closed", "Investigating"},
    "Closed": {"Investigating"},  # Controlled reopen with reason
}
SEVERITIES = {"Low", "Medium", "High", "Critical"}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def connect():
    """Open a transaction and always close its SQLite connection.

    sqlite3.Connection.__exit__ commits/rolls back but does not close.
    That leaves test databases locked on Windows until garbage collection.
    """
    DB.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB, timeout=15)
    try:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA journal_mode=WAL")
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
    finally:
        db.close()


def init_database():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS incidents (
          id TEXT PRIMARY KEY,
          case_id TEXT NOT NULL UNIQUE,
          title TEXT NOT NULL,
          severity TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'Open',
          assignee TEXT NOT NULL DEFAULT '',
          summary TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          priority TEXT NOT NULL DEFAULT 'P3',
          resolution_note TEXT NOT NULL DEFAULT '',
          closure_reason TEXT NOT NULL DEFAULT '',
          reopen_reason TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS activity (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          incident_id TEXT NOT NULL REFERENCES incidents(id),
          action TEXT NOT NULL,
          detail TEXT NOT NULL,
          actor TEXT NOT NULL DEFAULT 'Local analyst',
          recorded_at TEXT NOT NULL
        );
        """)
        init_evidence(db)
        init_investigation(db)
        init_alert_import(db)
        init_detection_rules(db)
        init_analyst_workflow(db)
        init_notification_centre(db)
        init_triage_store(db)
        init_collector_state(db)
        # Add fields without dropping or recreating existing incident/activity rows.
        existing = {r["name"] for r in db.execute("PRAGMA table_info(incidents)")}
        new_columns = {
            "priority": "TEXT NOT NULL DEFAULT 'P3'",
            "resolution_note": "TEXT NOT NULL DEFAULT ''",
            "closure_reason": "TEXT NOT NULL DEFAULT ''",
            "reopen_reason": "TEXT NOT NULL DEFAULT ''",
        }
        for column, definition in new_columns.items():
            if column not in existing:
                db.execute(f"ALTER TABLE incidents ADD COLUMN {column} {definition}")
                if column == "priority":
                    db.execute("""UPDATE incidents SET priority = CASE
                        WHEN severity = 'Critical' THEN 'P1'
                        WHEN severity = 'High' THEN 'P2'
                        WHEN severity = 'Medium' THEN 'P3'
                        ELSE 'P4' END""")
        # Phase 5.1 repair: older reopen operations cleared the closure text.
        # Recover the most recent recorded reasons from append-only activity.
        # Never replace a nonempty value or delete any history rows.
        for case_row in db.execute(
            "SELECT id, closure_reason, reopen_reason FROM incidents"
        ).fetchall():
            updates = {}
            history = db.execute(
                "SELECT action, detail FROM activity WHERE incident_id=? ORDER BY id DESC",
                (case_row["id"],),
            ).fetchall()
            if not case_row["closure_reason"]:
                for entry in history:
                    if entry["action"] == "Closed" and "closure_reason: " in entry["detail"]:
                        recorded = entry["detail"].split("closure_reason: ", 1)[1]
                        if " → " in recorded:
                            reason = recorded.split(" → ", 1)[1].split("; ", 1)[0].strip()
                            if reason:
                                updates["closure_reason"] = reason
                                break
            if not case_row["reopen_reason"]:
                for entry in history:
                    if entry["action"] == "Reopened" and "; Reopen reason: " in entry["detail"]:
                        reason = entry["detail"].rsplit("; Reopen reason: ", 1)[1].strip()
                        if reason:
                            updates["reopen_reason"] = reason
                            break
            for key, reason in updates.items():
                db.execute(f"UPDATE incidents SET {key}=? WHERE id=?", (reason, case_row["id"]))
        if not RESULTS.exists():
            return
        data = json.loads(RESULTS.read_text(encoding="utf-8"))
        version = data.get("versions", {}).get("v2", {})
        for case in version.get("cases", []):
            if not case.get("malicious"):
                continue
            incident_id = "INC-" + str(case["id"]).zfill(4)
            levels = [int(a.get("level", 0)) for a in case.get("alerts", [])]
            level = max(levels, default=0)
            severity = "Critical" if level >= 15 else "High" if level >= 12 else "Medium" if level >= 10 else "Low"
            when = now()
            db.execute("""INSERT OR IGNORE INTO incidents
                (id, case_id, title, severity, summary, created_at, updated_at, status, priority)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (incident_id, case["id"], str(case.get("name", "")),
                 severity, str(case.get("desc", "")), when, when, "New",
                 {"Critical":"P1", "High":"P2", "Medium":"P3", "Low":"P4"}[severity]))


def details(db, incident_id):
    row = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if row is None:
        return None
    obj = dict(row)
    obj["evidence"] = list_evidence(db, incident_id)
    obj["evidence_count"] = len(obj["evidence"])
    obj["linked_imported_alerts"] = linked_alerts(db, incident_id)
    obj["findings"] = list_findings(db, incident_id)
    obj["activity"] = [dict(r) for r in db.execute(
        "SELECT id, action, detail, actor, recorded_at FROM activity "
        "WHERE incident_id=? ORDER BY id DESC", (incident_id,))]
    return obj



def activity_query(db, query_string):
    """Return filtered audit rows using SQL parameters; no schema changes."""
    qs = parse_qs(query_string, keep_blank_values=True)
    def one(key):
        return qs.get(key, [""])[0].strip()

    search = one("search")[:200]
    case_id = one("case")
    actor = one("actor")
    assignee = one("assignee")
    action = one("action")
    start = one("from")
    end = one("to")
    order = one("sort") or "newest"
    if order not in {"newest", "oldest"}:
        raise ValueError("Invalid sort order")
    for value in (start, end):
        if value and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            raise ValueError("Dates must use YYYY-MM-DD")
        if value:
            try:
                datetime.strptime(value, "%Y-%m-%d")
            except ValueError as exc:
                raise ValueError("Invalid date") from exc
    if start and end and start > end:
        raise ValueError("Start date must not be after end date")

    conditions = []
    params = []
    if search:
        conditions.append("(a.detail LIKE ? OR a.action LIKE ? OR a.actor LIKE ? OR "
                          "a.incident_id LIKE ? OR i.title LIKE ?)")
        params.extend(["%" + search + "%"] * 5)
    if case_id:
        conditions.append("a.incident_id = ?")
        params.append(case_id)
    if actor:
        conditions.append("a.actor = ?")
        params.append(actor)
    if assignee:
        conditions.append("i.assignee = ?")
        params.append(assignee)
    if action:
        conditions.append("a.action = ?")
        params.append(action)
    if start:
        conditions.append("substr(a.recorded_at, 1, 10) >= ?")
        params.append(start)
    if end:
        conditions.append("substr(a.recorded_at, 1, 10) <= ?")
        params.append(end)
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    sort_sql = "DESC" if order == "newest" else "ASC"
    sql = ("SELECT a.id, a.incident_id, i.case_id, i.title AS incident_title, "
           "i.assignee AS current_assignee, a.action, a.detail, a.actor, a.recorded_at "
           "FROM activity a JOIN incidents i ON i.id=a.incident_id" + where +
           " ORDER BY a.recorded_at " + sort_sql + ", a.id " + sort_sql)
    rows = [dict(row) for row in db.execute(sql, params)]
    return rows


def csv_safe(value):
    """Prevent spreadsheet formulas running when analyst exports are opened."""
    text = str(value if value is not None else "")
    if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r", "\n")):
        return "'" + text
    return text


class Handler(BaseHTTPRequestHandler):
    def send_json(self, data, status=200):
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        route = urlparse(self.path).path
        if route in ("/", "/case-manager"):
            if not HTML.exists():
                return self.send_json({"error": "case_manager.html is missing"}, 404)
            payload = HTML.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            return self.wfile.write(payload)
        if route == "/assets/soc-network.svg":
            artwork = ROOT / "dashboard" / "soc-network.svg"
            if not artwork.is_file():
                return self.send_json({"error": "Artwork not found"}, 404)
            payload = artwork.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            return self.wfile.write(payload)
        if route == "/dashboard":
            if not SOC_HTML.exists():
                return self.send_json({"error": "Run python -X utf8 tools/lab.py first"}, 404)
            payload = SOC_HTML.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            return self.wfile.write(payload)
        if route.startswith("/api/lab-triage/"):
            parts = route.strip("/").split("/")
            if len(parts) != 4:
                return self.send_json({"error": "Invalid triage path"}, 404)
            try:
                with connect() as db:
                    return self.send_json(get_lab_triage(db,parts[2],parts[3]))
            except ValueError as exc:
                return self.send_json({"error": str(exc)}, 400)
        if route == "/api/health":
            return self.send_json({"status": "ok", "mode": "local-simulation", "database": "SQLite"})
        if route == "/api/notifications":
            with connect() as db:
                return self.send_json(notification_listing(db))
        if route == "/api/analyst-workflow":
            with connect() as db:
                return self.send_json(analyst_dashboard(db))
        if route == "/api/detection-engineering/overview":
            with connect() as db:
                return self.send_json(detection_overview(db))
        if route == "/api/detection-engineering/benchmark":
            with connect() as db:
                return self.send_json(detection_benchmark(db))
        if route == "/api/detection-engineering/rules":
            with connect() as db:
                return self.send_json({"rules": detection_rules(db), "read_only_recommendations": True})
        if route == "/api/ingestion/history":
            with connect() as db:
                return self.send_json(ingestion_history(db))
        if route == "/api/ingestion/correlation":
            try:
                ip = parse_qs(urlparse(self.path).query).get("ip", [""])[0].strip()
                with connect() as db:
                    return self.send_json(ingestion_correlation(db, ip))
            except ValueError as exc:
                return self.send_json({"error": str(exc)}, 400)
        if route == "/api/ingestion/manager-readiness":
            return self.send_json(manager_readiness_status())
        if route == "/api/alerts/sample":
            return self.send_json({"content": alert_sample_text(), "mode": "sample"})
        if route == "/api/alerts/imported":
            try:
                query = parse_qs(urlparse(self.path).query)
                focus = query.get("ip", [""])[0].strip()
                with connect() as db:
                    return self.send_json(imported_alert_listing(db, focus))
            except ValueError as exc:
                return self.send_json({"error": str(exc)}, 400)
        parts = route.strip("/").split("/")
        if len(parts) == 4 and parts[:3] == ["api", "alerts", "imported"] and parts[3].isdigit():
            with connect() as db:
                result = alert_detail(db, int(parts[3]))
            return self.send_json(result if result else {"error": "Imported alert not found"},
                                  200 if result else 404)
        if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "imported-alerts":
            with connect() as db:
                if not db.execute("SELECT 1 FROM incidents WHERE id=?", (parts[2],)).fetchone():
                    return self.send_json({"error": "Incident not found"}, 404)
                return self.send_json({"alerts": linked_alerts(db, parts[2])})
        if route == "/api/alerts/imported.csv":
            try:
                query = parse_qs(urlparse(self.path).query)
                focus = query.get("ip", [""])[0].strip()
                with connect() as db:
                    # CSV export is bounded to 1000 rows and does not export raw JSON.
                    snapshot = imported_alert_listing(db, focus)
                    rows = db.execute(
                        """SELECT id,alert_time,alert_id,rule_id,rule_level,description,
                           agent_name,source_ip,username,mitre_ids,origin FROM imported_alerts """ +
                        ("WHERE source_ip=? " if focus else "") +
                        "ORDER BY id DESC LIMIT 1000", (focus,) if focus else ()
                    ).fetchall()
                output = io.StringIO()
                fields = ["id","alert_time","alert_id","rule_id","rule_level","description",
                          "agent_name","source_ip","username","mitre_ids","origin"]
                writer = csv.DictWriter(output, fieldnames=fields, lineterminator="\r\n")
                writer.writeheader()
                for row in rows:
                    obj = dict(row)
                    obj["mitre_ids"] = ", ".join(json.loads(obj["mitre_ids"]))
                    writer.writerow({key: csv_safe(obj.get(key)) for key in fields})
                data = ("\ufeff" + output.getvalue()).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="imported-wazuh-alerts.csv"')
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                return self.wfile.write(data)
            except ValueError as exc:
                return self.send_json({"error": str(exc)}, 400)
        if route in ("/api/activity", "/api/activity.csv"):
            try:
                with connect() as db:
                    rows = activity_query(db, urlparse(self.path).query)
                if route == "/api/activity":
                    return self.send_json({"entries": rows, "total": len(rows), "mode": "local-simulation"})
                output = io.StringIO()
                fields = ["id", "recorded_at", "incident_id", "case_id",
                          "incident_title", "action", "actor", "current_assignee", "detail"]
                writer = csv.DictWriter(output, fieldnames=fields, lineterminator="\r\n")
                writer.writeheader()
                for row in rows:
                    writer.writerow({key: csv_safe(row.get(key)) for key in fields})
                data = ("\ufeff" + output.getvalue()).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="soc-activity-history.csv"')
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                return self.wfile.write(data)
            except ValueError as exc:
                return self.send_json({"error": str(exc)}, 400)
        if route.startswith("/reports/") and route.count("/") == 2:
            incident_id = route.split("/")[-1]
            with connect() as db:
                incident = details(db, incident_id)
            if incident is None:
                return self.send_json({"error": "Incident not found"}, 404)
            try:
                payload = render_report(incident, RESULTS)
            except (ValueError, OSError, json.JSONDecodeError):
                return self.send_json({"error": "Report generation failed"}, 500)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            return self.wfile.write(payload)
        parts = route.strip("/").split("/")
        if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] in {"investigation", "findings"}:
            incident_id = parts[2]
            with connect() as db:
                row = db.execute("SELECT case_id FROM incidents WHERE id=?", (incident_id,)).fetchone()
                if row is None:
                    return self.send_json({"error": "Case not found"}, 404)
                case_id = row["case_id"]
                if parts[3] == "findings":
                    return self.send_json({"findings": list_findings(db, incident_id), "mode": "local-simulation"})
            try:
                query = parse_qs(urlparse(self.path).query)
                focus = query.get("ip", [""])[0].strip()
                return self.send_json(build_investigation(RESULTS, case_id, focus))
            except ValueError as exc:
                return self.send_json({"error": str(exc)}, 400)
            except (OSError, json.JSONDecodeError):
                return self.send_json({"error": "Simulation investigation dataset unavailable"}, 503)
        parts = route.strip("/").split("/")
        if len(parts) >= 4 and parts[:2] == ["api", "cases"] and parts[3] == "evidence":
            incident_id = parts[2]
            with connect() as db:
                if db.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone() is None:
                    return self.send_json({"error": "Case not found"}, 404)
                if len(parts) == 4:
                    return self.send_json({"evidence": list_evidence(db, incident_id), "mode": "local-simulation"})
                if len(parts) == 6 and parts[4].isdigit():
                    row = get_evidence(db, incident_id, int(parts[4]))
                    if row is None:
                        return self.send_json({"error": "Evidence not found"}, 404)
                    if parts[5] == "verify":
                        return self.send_json(verify_evidence(row))
                    if parts[5] == "download":
                        payload = bytes(row["payload"])
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Disposition", "attachment; filename=evidence-" + str(row["id"]) + ".bin")
                        self.send_header("Cache-Control", "no-store")
                        self.send_header("X-Content-Type-Options", "nosniff")
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        return self.wfile.write(payload)
            return self.send_json({"error": "Not found"}, 404)
        with connect() as db:
            if route == "/api/cases":
                cases = [dict(row) for row in db.execute(
                    "SELECT * FROM incidents ORDER BY updated_at DESC, id")]
                return self.send_json({"cases": cases, "mode": "local-simulation"})
            if route.startswith("/api/cases/") and route.count("/") == 3:
                result = details(db, route.split("/")[-1])
                return self.send_json(result if result else {"error": "Case not found"}, 200 if result else 404)
        self.send_json({"error": "Not found"}, 404)

    def read_body(self, max_size=16384):
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= max_size:
            raise ValueError("JSON body exceeds allowed size")
        body = json.loads(self.rfile.read(size).decode("utf-8"))
        if not isinstance(body, dict):
            raise ValueError("Expected a JSON object")
        return body

    def change(self, note=False):
        route = urlparse(self.path).path
        parts = route.strip("/").split("/")
        if len(parts) < 3 or parts[:2] != ["api", "cases"]:
            return self.send_json({"error": "Not found"}, 404)
        incident_id = parts[2]
        if not (len(parts) == 3 and not note or len(parts) == 4 and parts[3] == "notes" and note):
            return self.send_json({"error": "Not found"}, 404)
        try:
            body = self.read_body()
            with connect() as db:
                if db.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone() is None:
                    return self.send_json({"error": "Case not found"}, 404)
                current = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
                if note:
                    if current["status"] == "Closed":
                        raise ValueError("Closed cases must be reopened before adding notes")
                    msg = body.get("note")
                    if not isinstance(msg, str) or not msg.strip() or len(msg) > 4000:
                        raise ValueError("Note must contain 1–4000 characters")
                    action, detail = "Note", msg.strip()
                else:
                    allowed = {"status", "assignee", "severity", "priority",
                               "resolution_note", "closure_reason", "reopen_reason"}
                    if not body or not set(body).issubset(allowed):
                        raise ValueError("Provide supported fields: " + ", ".join(sorted(allowed)))
                    changes = {}
                    for key, value in body.items():
                        if not isinstance(value, str):
                            raise ValueError(key + " must be text")
                        value = value.strip()
                        if key == "status" and value not in STATUSES:
                            raise ValueError("Invalid incident status")
                        if key == "severity" and value not in SEVERITIES:
                            raise ValueError("Invalid severity")
                        if key == "priority" and value not in PRIORITIES:
                            raise ValueError("Invalid priority; choose P1, P2, P3 or P4")
                        if key == "assignee" and len(value) > 100:
                            raise ValueError("Assignee is too long")
                        if key in {"resolution_note", "closure_reason", "reopen_reason"} and len(value) > 4000:
                            raise ValueError(key + " must not exceed 4000 characters")
                        changes[key] = value
                    new_status = changes.get("status", current["status"])
                    old_status = current["status"]
                    if old_status != new_status and new_status not in TRANSITIONS.get(old_status, set()):
                        raise ValueError(f"Invalid transition: {old_status} to {new_status}")
                    reopen = old_status in {"Resolved", "Closed"} and new_status == "Investigating"
                    if reopen and not changes.get("reopen_reason", ""):
                        raise ValueError("Reopening a case requires a reason")
                    if "reopen_reason" in changes and not reopen:
                        raise ValueError("Reopen reason can only be submitted while reopening a case")
                    if old_status == "Closed" and not reopen:
                        raise ValueError("Closed cases are read-only until reopened with a reason")
                    if new_status == "Resolved" and not (changes.get("resolution_note", current["resolution_note"])).strip():
                        raise ValueError("Resolution notes are required before marking a case Resolved")
                    if new_status == "Closed":
                        if not (changes.get("resolution_note", current["resolution_note"])).strip():
                            raise ValueError("Resolution notes are required before closing a case")
                        if not (changes.get("closure_reason", current["closure_reason"])).strip():
                            raise ValueError("A closure reason is required before closing a case")
                    reason = changes.pop("reopen_reason", "")
                    if reopen:
                        changes["reopen_reason"] = reason
                    modified = {k: v for k, v in changes.items() if v != current[k]}
                    if not modified and not reopen:
                        raise ValueError("No changes to save")
                    for key, value in modified.items():
                        db.execute(f"UPDATE incidents SET {key}=?, updated_at=? WHERE id=?",
                                   (value, now(), incident_id))
                    action = ("Reopened" if reopen else
                              "Closed" if new_status == "Closed" and new_status != old_status else
                              "Resolved" if new_status == "Resolved" and new_status != old_status else
                              "Transition" if new_status != old_status else "Updated")
                    detail = "; ".join(f"{k}: {current[k]} → {v}" for k, v in modified.items())
                    if reopen:
                        detail += "; Reopen reason: " + reason
                timestamp = now()
                db.execute("INSERT INTO activity (incident_id, action, detail, recorded_at) VALUES (?, ?, ?, ?)",
                           (incident_id, action, detail, timestamp))
                db.execute("UPDATE incidents SET updated_at=? WHERE id=?", (timestamp, incident_id))
                result = details(db, incident_id)
            self.send_json(result)
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            self.send_json({"error": str(exc)}, 400)
        except sqlite3.Error:
            self.send_json({"error": "Database operation failed"}, 500)

    def do_PATCH(self):
        route = urlparse(self.path).path
        parts = route.strip("/").split("/")
        if len(parts) == 4 and parts[:3] == ["api", "notifications", "state"]:
            try:
                payload = self.read_body()
                with connect() as db:
                    state = change_notification_state(db, parts[3], payload)
                return self.send_json({"state": state})
            except LookupError as exc:
                return self.send_json({"error": str(exc)}, 404)
            except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                return self.send_json({"error": str(exc)}, 400)

        if len(parts) == 4 and parts[:3] == ["api","detection-engineering","rules"]:
            try:
                body = self.read_body()
                with connect() as db:
                    before = next((r for r in detection_rules(db) if r["id"] == parts[3]), None)
                    updated = edit_detection_rule(db, parts[3], body)
                    audit_rule_change(db, parts[3], before, updated)
                return self.send_json({"rule": updated})
            except LookupError as exc:
                return self.send_json({"error": str(exc)}, 404)
            except (ValueError,json.JSONDecodeError,UnicodeDecodeError) as exc:
                return self.send_json({"error": str(exc)}, 400)
        self.change(note=False)

    def do_POST(self):
        route = urlparse(self.path).path
        if route.startswith("/api/lab-triage/"):
            parts=route.strip("/").split("/")
            if len(parts)!=4:
                return self.send_json({"error":"Invalid triage path"},404)
            try:
                payload=self.read_body()
                with connect() as db:
                    return self.send_json(save_lab_triage(db,parts[2],parts[3],payload))
            except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                return self.send_json({"error":str(exc)},400)

        parts = route.strip("/").split("/")
        if len(parts) == 4 and parts[:2] == ["api", "analyst-workflow"] and parts[3] in ("review", "escalate"):
            try:
                body = self.read_body()
                if parts[3] == "review":
                    with connect() as db:
                        result = analyst_review(db, parts[2], body)
                    return self.send_json({"review": result}, 201)
                with connect() as db:
                    result = analyst_escalate(db, parts[2], body)
                return self.send_json({"escalation": result}, 201)
            except LookupError as exc:
                return self.send_json({"error": str(exc)}, 404)
            except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                return self.send_json({"error": str(exc)}, 400)
            except sqlite3.IntegrityError:
                return self.send_json({"error": "Escalation already recorded"}, 409)
        parts = route.strip("/").split("/")
        if len(parts) == 5 and parts[:3] == ["api", "alerts", "imported"] and parts[3].isdigit() and parts[4] == "link":
            try:
                body = self.read_body()
                if not isinstance(body, dict) or set(body) - {"incident_id", "justification", "actor"}:
                    raise ValueError("Unsupported link fields")
                incident_id = body.get("incident_id")
                if not isinstance(incident_id, str) or not incident_id.startswith("INC-") or len(incident_id) > 50:
                    raise ValueError("Choose a valid incident ID")
                with connect() as db:
                    linked = link_alert(db, int(parts[3]), incident_id,
                                        body.get("justification"), body.get("actor", "Local analyst"))
                    db.execute("""INSERT INTO activity (incident_id,action,detail,recorded_at,actor)
                                  VALUES (?,'Imported alert linked',?,?,?)""",
                               (incident_id, "Imported alert #" + str(linked["imported_alert_id"]) +
                                " (rule " + linked["alert_rule"] + "; " + linked["origin"] +
                                ") linked by analyst. Justification: " + linked["justification"],
                                linked["linked_at"],linked["actor"]))
                    db.execute("UPDATE incidents SET updated_at=? WHERE id=?", (linked["linked_at"],incident_id))
                return self.send_json({"link": linked}, 201)
            except LookupError as exc:
                return self.send_json({"error": str(exc)}, 404)
            except (ValueError,json.JSONDecodeError,UnicodeDecodeError) as exc:
                return self.send_json({"error": str(exc)}, 400)
            except sqlite3.IntegrityError:
                return self.send_json({"error": "Alert already linked"}, 409)
        if route == "/api/alerts/import":
            try:
                body = self.read_body(max_size=1150000)
                if not isinstance(body, dict) or not {"content", "origin"} <= set(body) or set(body) - {"content", "origin", "source_name"}:
                    raise ValueError("Provide content, origin and optional source_name")
                if not isinstance(body["content"], str):
                    raise ValueError("Import content must be text")
                with connect() as db:
                    result = import_alert_text(db, body["content"], body["origin"], body.get("source_name", ""))
                return self.send_json(result, 201)
            except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                return self.send_json({"error": str(exc)}, 400)
            except sqlite3.Error:
                return self.send_json({"error": "Import failed"}, 500)
        if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "findings":
            incident_id = parts[2]
            try:
                body = self.read_body()
                with connect() as db:
                    row = db.execute("SELECT status FROM incidents WHERE id=?", (incident_id,)).fetchone()
                    if row is None:
                        return self.send_json({"error": "Case not found"}, 404)
                    if row["status"] == "Closed":
                        raise ValueError("Closed cases must be reopened before recording findings")
                    finding = save_finding(db, incident_id, body)
                    timestamp = now()
                    detail = ("Finding #" + str(finding["id"]) + ": " + finding["verdict"] +
                              "; analyst: " + finding["analyst"] +
                              "; linked evidence IDs: " + (", ".join(map(str, finding["evidence_refs"])) or "none") +
                              "; notes: " + finding["narrative"])
                    db.execute("""INSERT INTO activity (incident_id, action, detail, recorded_at)
                                  VALUES (?, 'Finding recorded', ?, ?)""", (incident_id, detail, timestamp))
                    db.execute("UPDATE incidents SET updated_at=? WHERE id=?", (timestamp, incident_id))
                return self.send_json({"finding": finding}, 201)
            except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                return self.send_json({"error": str(exc)}, 400)
            except sqlite3.Error:
                return self.send_json({"error": "Unable to record finding"}, 500)
        if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "evidence":
            incident_id = parts[2]
            try:
                body = self.read_body(max_size=400000)
                item = prepare_evidence(body)
                with connect() as db:
                    row = db.execute("SELECT status FROM incidents WHERE id=?", (incident_id,)).fetchone()
                    if row is None:
                        return self.send_json({"error": "Case not found"}, 404)
                    if row["status"] == "Closed":
                        raise ValueError("Closed cases must be reopened before adding evidence")
                    evidence_id = register_evidence(db, incident_id, item)
                    timestamp = now()
                    desc = ("Evidence #" + str(evidence_id) + ": " + item["filename"] +
                            " (" + item["kind"] + ", " + str(item["byte_size"]) +
                            " bytes); SHA-256 " + item["sha256"] +
                            ("; Event ID " + item["event_id"] if item["event_id"] else "") +
                            ("; Source IP " + item["source_ip"] if item["source_ip"] else ""))
                    db.execute("""INSERT INTO activity (incident_id, action, detail, recorded_at)
                                  VALUES (?, 'Evidence added', ?, ?)""",
                               (incident_id, desc, timestamp))
                    db.execute("UPDATE incidents SET updated_at=? WHERE id=?", (timestamp, incident_id))
                    evidence = get_evidence(db, incident_id, evidence_id)
                return self.send_json({"evidence": evidence_public(evidence)}, 201)
            except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                return self.send_json({"error": str(exc)}, 400)
            except sqlite3.Error:
                return self.send_json({"error": "Evidence storage failed"}, 500)
        self.change(note=True)

    def log_message(self, fmt, *args):
        print("[local case server] " + fmt % args)


if __name__ == "__main__":
    init_database()
    print("SOC dashboard: http://127.0.0.1:%s/dashboard" % PORT)
    print("Standalone case manager: http://127.0.0.1:%s/" % PORT)
    print("LOCAL ONLY — simulation case data; Ctrl+C to stop.")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
