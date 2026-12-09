"""Smoke tests for local SOC incident persistence and API.

Run: python -m unittest discover -s tests -v
"""
import importlib.util
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

MODULE_PATH = Path(__file__).resolve().parents[1] / "tools" / "case_server.py"
sys.path.insert(0, str(MODULE_PATH.parent))
spec = importlib.util.spec_from_file_location("case_server", MODULE_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class CaseServerTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.original_db = mod.DB
        self.original_results = mod.RESULTS
        mod.DB = Path(self.folder.name) / "test.sqlite3"
        mod.RESULTS = Path(self.folder.name) / "results.json"
        example = {
            "versions": {
                "v2": {
                    "cases": [
                        {"id": "C03", "name": "Brute force login", "desc": "Controlled incident",
                         "malicious": True, "alerts": [{"level": 12}]},
                        {"id": "C00", "name": "Normal day", "desc": "Benign control",
                         "malicious": False, "alerts": []}
                    ]
                }
            }
        }
        mod.RESULTS.write_text(json.dumps(example), encoding="utf-8")
        mod.init_database()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:" + str(self.server.server_port)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        mod.DB = self.original_db
        mod.RESULTS = self.original_results
        self.folder.cleanup()

    def request(self, route, method="GET", data=None):
        payload = json.dumps(data).encode("utf-8") if data is not None else None
        req = Request(self.base + route, data=payload, method=method,
                      headers={"Content-Type": "application/json"})
        with urlopen(req, timeout=5) as response:
            return json.load(response)

    def test_soc_workspace_navigation_and_offline_reporting_contract(self):
        template = (MODULE_PATH.parent.parent / "dashboard" / "template.html").read_text(encoding="utf-8")
        for marker in (
            'id="soc-overview"', 'id="soc-workspace-head"', 'id="detect-view"',
            'id="evidence-section"', 'id="persistent-cases"', 'id="audit-centre"',
            'id="frameworks-section"', 'id="saved-report-collection"',
            'id="incident-section"', 'id="soc-about"', 'id="mail-centre"',
            'id="opsLiveMode"', 'id="opsLabMode"', 'id="savedReportsList"',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, template)
        self.assertIn("const workspacePages=", template)
        self.assertIn("function navigateSocView(view)", template)
        self.assertIn("function renderOpsDetection()", template)
        self.assertIn("function loadSavedReports()", template)
        self.assertIn("Live Wazuh · Not connected", template)
        self.assertIn("No real alert counts or response metrics are available.", template)

    def test_connections_close_after_transaction(self):
        # On Windows, an open SQLite connection prevents TemporaryDirectory cleanup.
        with mod.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 1)
        with self.assertRaises(sqlite3.ProgrammingError):
            db.execute("SELECT 1")

    def test_blue_network_notification_inbox_and_saved_state(self):
        # Inbox is derived from real local actions, never fake delivered mail.
        empty = self.request("/api/notifications")
        self.assertEqual(empty["mode"], "local-notifications")
        self.assertEqual(empty["total"], 0)
        self.assertIn("not email", empty["disclaimer"])
        self.request("/api/cases/INC-0C03/notes", "POST",
                     {"note": "Offline analyst note for local inbox testing."})
        inbox = self.request("/api/notifications")
        self.assertEqual(inbox["total"], 1)
        self.assertEqual(inbox["unread"], 1)
        note = inbox["items"][0]
        self.assertEqual(note["incident_id"], "INC-0C03")
        self.assertEqual(note["delivery_status"], "local-only")
        self.assertEqual(note["source"], "Incident activity")
        identifier = note["id"]
        state = self.request("/api/notifications/state/" + identifier, "PATCH",
                             {"is_read": True, "is_starred": True})["state"]
        self.assertTrue(state["is_read"])
        self.assertTrue(state["is_starred"])
        self.assertEqual(self.request("/api/notifications")["unread"], 0)
        self.assertEqual(self.request("/api/notifications")["starred"], 1)
        mod.init_database()
        persisted = self.request("/api/notifications")
        self.assertEqual(persisted["items"][0]["id"], identifier)
        self.assertTrue(persisted["items"][0]["is_starred"])
        self.assertTrue(persisted["items"][0]["is_read"])
        with self.assertRaises(HTTPError) as malformed:
            self.request("/api/notifications/state/" + identifier, "PATCH",
                         {"is_starred": "true"})
        self.assertEqual(malformed.exception.code, 400)
        with self.assertRaises(HTTPError) as unknown:
            self.request("/api/notifications/state/activity-9999999", "PATCH",
                         {"is_read": True})
        self.assertEqual(unknown.exception.code, 404)
        self.assertEqual(self.request("/api/notifications")["total"], 1)

    def test_notifications_from_reviews_and_rule_tuning(self):
        sample = self.request("/api/alerts/sample")["content"]
        self.request("/api/alerts/import", "POST", {"content": sample, "origin": "sample"})
        finding = self.request("/api/analyst-workflow")["findings"][0]
        self.request("/api/analyst-workflow/"+finding["finding_key"]+"/review", "POST", {
            "verdict": "Inconclusive", "reason": "Needs further simulated verification.",
            "analyst": "Lab Analyst"})
        self.request("/api/detection-engineering/rules/DE-001", "PATCH",
                     {"minimum_events": 2})
        inbox = self.request("/api/notifications")
        categories = {item["category"] for item in inbox["items"]}
        self.assertIn("Analyst review", categories)
        self.assertIn("Detection rule", categories)
        self.assertTrue(all(item["delivery_status"] == "local-only"
                            for item in inbox["items"]))

    def test_seed_and_persistence(self):
        listing = self.request("/api/cases")
        self.assertEqual(len(listing["cases"]), 1)
        incident_id = listing["cases"][0]["id"]
        self.assertEqual(listing["cases"][0]["severity"], "High")
        self.request("/api/cases/" + incident_id, "PATCH",
                     {"status": "Triaged", "assignee": "Demo analyst"})
        self.request("/api/cases/" + incident_id, "PATCH",
                     {"status": "Investigating"})
        self.request("/api/cases/" + incident_id + "/notes", "POST",
                     {"note": "Examined synthetic authentication events."})
        updated = self.request("/api/cases/" + incident_id)
        self.assertEqual(updated["status"], "Investigating")
        self.assertEqual(updated["assignee"], "Demo analyst")
        self.assertEqual(len(updated["activity"]), 3)
        mod.init_database()  # restart/init does not destroy existing data
        reloaded = self.request("/api/cases/" + incident_id)
        self.assertEqual(reloaded["status"], "Investigating")
        self.assertEqual(len(reloaded["activity"]), 3)


    def test_cross_case_activity_filters_and_csv(self):
        # Seed a second attack without changing existing case records.
        with mod.connect() as db:
            db.execute("""INSERT INTO incidents
                (id, case_id, title, severity, status, assignee, summary, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ("INC-0C04", "C04", "Password spraying", "Medium", "Open",
                 "", "Another synthetic incident", mod.now(), mod.now()))
        first_id = "INC-0C03"
        self.request("/api/cases/" + first_id, "PATCH",
                     {"status": "Triaged", "assignee": "Demo analyst"})
        self.request("/api/cases/INC-0C04/notes", "POST",
                     {"note": "Review correlated sign-in failures"})
        all_history = self.request("/api/activity")
        self.assertEqual(all_history["total"], 2)
        self.assertEqual(len(self.request("/api/activity?case=INC-0C04")["entries"]), 1)
        self.assertEqual(len(self.request("/api/activity?action=Note")["entries"]), 1)
        self.assertEqual(len(self.request("/api/activity?assignee=Demo%20analyst")["entries"]), 1)
        self.assertEqual(len(self.request("/api/activity?search=correlated")["entries"]), 1)
        asc = self.request("/api/activity?sort=oldest")["entries"]
        self.assertEqual(asc[0]["action"], "Transition")
        with urlopen(self.base + "/api/activity.csv?action=Note", timeout=5) as reply:
            data = reply.read().decode("utf-8-sig")
            self.assertEqual(reply.headers.get_content_type(), "text/csv")
        self.assertIn("INC-0C04", data)
        self.assertIn("Review correlated", data)
        self.assertNotIn("INC-0C03", data)

    def test_activity_rejects_invalid_dates_and_sort(self):
        for query in ("from=2026-99-01", "sort=random",
                      "from=2026-12-05&to=2026-12-01"):
            with self.subTest(query=query), self.assertRaises(HTTPError) as error:
                self.request("/api/activity?" + query)
            self.assertEqual(error.exception.code, 400)

    def test_csv_formula_escape(self):
        self.assertTrue(mod.csv_safe("=HYPERLINK(1)").startswith("'"))
        self.assertEqual(mod.csv_safe("Routine note"), "Routine note")

    def test_printable_report_uses_saved_notes(self):
        incident_id = "INC-0C03"
        self.request("/api/cases/" + incident_id + "/notes", "POST",
                     {"note": "Account login investigated in a controlled simulation."})
        with urlopen(self.base + "/reports/" + incident_id, timeout=5) as reply:
            self.assertEqual(reply.headers.get_content_type(), "text/html")
            html = reply.read().decode("utf-8")
        self.assertIn("Print / Save as PDF", html)
        self.assertIn("Account login investigated", html)
        self.assertIn("SIMULATION ONLY", html)
        self.assertIn("INC-0C03", html)

    def test_controlled_lifecycle_and_closure(self):
        incident_id = "INC-0C03"
        case = lambda: self.request("/api/cases/" + incident_id)
        self.assertEqual(case()["status"], "New")
        self.assertEqual(case()["priority"], "P2")
        self.assertBadTransition(incident_id, {"status": "Resolved", "resolution_note": "Done"})
        for status in ("Triaged", "Investigating", "Contained"):
            self.request("/api/cases/" + incident_id, "PATCH", {"status": status})
        self.assertBadTransition(incident_id, {"status": "Resolved"})
        self.request("/api/cases/" + incident_id, "PATCH",
                     {"status": "Resolved", "resolution_note": "Account credentials reset after controlled test."})
        self.assertBadTransition(incident_id, {"status": "Closed"})
        self.request("/api/cases/" + incident_id, "PATCH",
                     {"status": "Closed", "closure_reason": "Verified controlled scenario, no outstanding work."})
        self.assertBadTransition(incident_id, {"severity": "Low"})
        self.assertBadTransition(incident_id, {"status": "Investigating"})
        self.request("/api/cases/" + incident_id, "PATCH",
                     {"status": "Investigating", "reopen_reason": "New validation evidence received."})
        self.assertEqual(case()["status"], "Investigating")
        self.assertEqual(case()["closure_reason"], "Verified controlled scenario, no outstanding work.")
        self.assertEqual(case()["reopen_reason"], "New validation evidence received.")
        mod.init_database()
        self.assertEqual(case()["closure_reason"], "Verified controlled scenario, no outstanding work.")
        self.assertEqual(case()["reopen_reason"], "New validation evidence received.")
        self.assertTrue(any(a["action"] == "Reopened" for a in case()["activity"]))
        mod.init_database()
        self.assertEqual(case()["priority"], "P2")

    def assertBadTransition(self, incident_id, body):
        with self.assertRaises(HTTPError) as error:
            self.request("/api/cases/" + incident_id, "PATCH", body)
        self.assertEqual(error.exception.code, 400)

    def test_recover_prior_erased_closure_from_audit(self):
        incident_id = "INC-0C03"
        with mod.connect() as db:
            db.execute("UPDATE incidents SET status='Investigating', closure_reason='', reopen_reason='' WHERE id=?",
                       (incident_id,))
            db.execute("""INSERT INTO activity (incident_id, action, detail, recorded_at)
                VALUES (?, 'Closed', 'status: Resolved → Closed; closure_reason:  → Completed simulation successfully.', ?)""",
                (incident_id, mod.now()))
            db.execute("""INSERT INTO activity (incident_id, action, detail, recorded_at)
                VALUES (?, 'Reopened', 'status: Closed → Investigating; closure_reason: Completed simulation successfully. → ; Reopen reason: Further review required.', ?)""",
                (incident_id, mod.now()))
        mod.init_database()
        case = self.request("/api/cases/" + incident_id)
        self.assertEqual(case["closure_reason"], "Completed simulation successfully.")
        self.assertEqual(case["reopen_reason"], "Further review required.")

    def test_priority_validation_and_activity(self):
        incident_id = "INC-0C03"
        self.assertBadTransition(incident_id, {"priority": "P0"})
        self.request("/api/cases/" + incident_id, "PATCH", {"priority": "P1"})
        case = self.request("/api/cases/" + incident_id)
        self.assertEqual(case["priority"], "P1")
        self.assertEqual(case["activity"][0]["action"], "Updated")

    def test_migrate_legacy_database_without_losing_history(self):
        # Replace test DB with the pre-Phase-5 schema and verify in-place migration.
        with mod.connect() as db:
            db.execute("DROP TABLE activity")
            db.execute("DROP TABLE incidents")
            db.execute("""CREATE TABLE incidents (
                id TEXT PRIMARY KEY, case_id TEXT NOT NULL UNIQUE, title TEXT NOT NULL,
                severity TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Open',
                assignee TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""")
            db.execute("""CREATE TABLE activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL REFERENCES incidents(id),
                action TEXT NOT NULL, detail TEXT NOT NULL, actor TEXT NOT NULL DEFAULT 'Local analyst',
                recorded_at TEXT NOT NULL)""")
            db.execute("""INSERT INTO incidents (id, case_id, title, severity, status, created_at, updated_at)
                          VALUES ('INC-0C03', 'C03', 'Previous incident', 'High', 'Open',
                                  '2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00')""")
            db.execute("""INSERT INTO activity (incident_id, action, detail, recorded_at)
                          VALUES ('INC-0C03','Note','Previously saved evidence','2026-01-01T00:00:00+00:00')""")
        mod.init_database()
        case = self.request("/api/cases/INC-0C03")
        self.assertEqual(case["status"], "Open")
        self.assertEqual(case["title"], "Previous incident")
        self.assertEqual(case["priority"], "P2")
        self.assertEqual(case["activity"][0]["detail"], "Previously saved evidence")
        self.request("/api/cases/INC-0C03", "PATCH", {"status": "Triaged"})

    def test_phase10_queue_review_escalate_and_persist(self):
        sample = self.request("/api/alerts/sample")["content"]
        self.request("/api/alerts/import", "POST",
                     {"content": sample, "origin": "sample"})
        dashboard = self.request("/api/analyst-workflow")
        self.assertEqual(dashboard["summary"]["active_findings"], 1)
        self.assertEqual(dashboard["summary"]["pending"], 1)
        finding = dashboard["findings"][0]
        key = finding["finding_key"]
        self.assertTrue(key.startswith("FD-"))
        self.assertEqual(finding["review_status"], "Pending review")
        with self.assertRaises(HTTPError) as premature:
            self.request("/api/analyst-workflow/"+key+"/escalate", "POST", {
                "mode": "existing", "incident_id": "INC-0C03",
                "analyst": "Lab reviewer",
                "explanation": "Review must precede analyst escalation"})
        self.assertEqual(premature.exception.code, 400)
        self.request("/api/analyst-workflow/"+key+"/review", "POST", {
            "verdict": "True positive", "reason": "Sample demonstrates failed logins then success",
            "analyst": "Lab reviewer"})
        reviewed = self.request("/api/analyst-workflow")
        self.assertEqual(reviewed["summary"]["reviewed"], 1)
        self.assertEqual(reviewed["summary"]["review_coverage_percent"], 100.0)
        linked = self.request("/api/analyst-workflow/"+key+"/escalate", "POST", {
            "mode": "existing", "incident_id": "INC-0C03",
            "analyst": "Lab reviewer",
            "explanation": "This imported demonstration is relevant to the incident."})["escalation"]
        self.assertEqual(linked["incident_id"], "INC-0C03")
        self.assertEqual(len(self.request("/api/cases/INC-0C03/imported-alerts")["alerts"]), 3)
        self.assertTrue(any(a["action"] == "Detection escalated"
                            for a in self.request("/api/cases/INC-0C03")["activity"]))
        self.assertEqual(self.request("/api/analyst-workflow")["summary"]["total_manual_escalations"], 1)
        with self.assertRaises(HTTPError) as duplicate:
            self.request("/api/analyst-workflow/"+key+"/escalate", "POST", {
                "mode": "existing", "incident_id": "INC-0C03",
                "analyst": "Lab reviewer",
                "explanation": "This imported demonstration is relevant to the incident."})
        self.assertEqual(duplicate.exception.code, 400)
        mod.init_database()
        self.assertEqual(self.request("/api/analyst-workflow")["summary"]["reviewed"], 1)

    def test_phase10_false_positive_blocked_and_new_case(self):
        sample = self.request("/api/alerts/sample")["content"]
        self.request("/api/alerts/import", "POST",
                     {"content": sample, "origin": "sample"})
        key = self.request("/api/analyst-workflow")["findings"][0]["finding_key"]
        endpoint = "/api/analyst-workflow/"+key
        self.request(endpoint+"/review", "POST", {
            "verdict": "False positive",
            "reason": "This is a synthetic false alarm scenario for the lab.",
            "analyst": "Lab reviewer"})
        payload = {"mode": "new", "incident_id": "", "analyst": "Lab reviewer",
                   "explanation": "Manually create a controlled offline detection case."}
        with self.assertRaises(HTTPError) as blocked:
            self.request(endpoint+"/escalate", "POST", payload)
        self.assertEqual(blocked.exception.code, 400)
        self.request(endpoint+"/review", "POST", {
            "verdict": "Inconclusive",
            "reason": "More investigation is needed before a final verdict.",
            "analyst": "Lab reviewer"})
        new = self.request(endpoint+"/escalate", "POST", payload)["escalation"]
        self.assertTrue(new["incident_id"].startswith("INC-DE-"))
        incident = self.request("/api/cases/"+new["incident_id"])
        self.assertEqual(incident["status"], "New")
        self.assertEqual(incident["priority"], "P2")
        self.assertEqual(len(self.request("/api/cases/"+new["incident_id"]+"/imported-alerts")["alerts"]), 3)
        self.assertEqual(self.request("/api/analyst-workflow")["summary"]["total_manual_escalations"], 1)

    def test_phase10b_review_revisions_are_persistent_and_false_positive_guarded(self):
        source = self.request("/api/alerts/sample")["content"]
        self.request("/api/alerts/import", "POST", {"content": source, "origin": "sample"})
        first = self.request("/api/analyst-workflow")["findings"][0]
        key = first["finding_key"]
        endpoint = "/api/analyst-workflow/"+key
        self.request(endpoint+"/review", "POST", {
            "verdict": "Inconclusive", "reason": "The imported example needs manual verification.",
            "analyst": "SOC Lab Analyst"})
        self.assertEqual(self.request("/api/analyst-workflow")["findings"][0]["verdict"], "Inconclusive")
        self.request(endpoint+"/review", "POST", {
            "verdict": "False positive",
            "reason": "Further synthetic validation showed benign demonstration data.",
            "analyst": "SOC Lab Analyst"})
        before = self.request("/api/analyst-workflow")
        self.assertEqual(before["findings"][0]["verdict"], "False positive")
        self.assertEqual(len(before["review_history"]), 2)
        self.assertEqual(before["summary"]["reviewed"], 1)
        with self.assertRaises(HTTPError) as blocked_existing:
            self.request(endpoint+"/escalate", "POST", {
                "mode": "existing", "incident_id": "INC-0C03",
                "analyst": "SOC Lab Analyst",
                "explanation": "Try to link a finding rejected as false positive."})
        self.assertEqual(blocked_existing.exception.code, 400)
        with self.assertRaises(HTTPError) as blocked_new:
            self.request(endpoint+"/escalate", "POST", {
                "mode": "new", "incident_id": "",
                "analyst": "SOC Lab Analyst",
                "explanation": "Try to create a case for a false positive."})
        self.assertEqual(blocked_new.exception.code, 400)
        self.assertEqual(self.request("/api/analyst-workflow")["summary"]["total_manual_escalations"], 0)
        mod.init_database()
        after = self.request("/api/analyst-workflow")
        self.assertEqual(after["findings"][0]["verdict"], "False positive")
        self.assertEqual(len(after["review_history"]), 2)
        self.assertEqual(after["summary"]["pending"], 0)
        self.assertEqual(after["summary"]["review_coverage_percent"], 100.0)

    def test_phase10_rule_tuning_is_audited(self):
        before = self.request("/api/analyst-workflow")
        self.assertEqual(before["rule_change_history"], [])
        self.request("/api/detection-engineering/rules/DE-001", "PATCH",
                     {"minimum_events": 2})
        changed = self.request("/api/analyst-workflow")
        self.assertEqual(len(changed["rule_change_history"]), 1)
        self.assertEqual(changed["rule_change_history"][0]["changes"]["minimum_events"],
                         {"before": 3, "after": 2})
        self.request("/api/detection-engineering/rules/DE-001", "PATCH",
                     {"minimum_events": 2})
        self.assertEqual(len(self.request("/api/analyst-workflow")["rule_change_history"]), 1)
        mod.init_database()
        self.assertEqual(len(self.request("/api/analyst-workflow")["rule_change_history"]), 1)

    def test_phase9_explainable_detections_and_fixture_metrics(self):
        demo = self.request("/api/alerts/sample")["content"]
        self.request("/api/alerts/import", "POST", {"content": demo, "origin": "sample"})
        data = self.request("/api/detection-engineering/overview")
        self.assertEqual(data["evaluated_alerts"], 3)
        self.assertTrue(data["read_only"])
        self.assertEqual(data["summary"]["rules_enabled"], 3)
        self.assertEqual(len(data["rules"]), 3)
        self.assertTrue(any(f["rule_id"] == "DE-002" for f in data["findings"]))
        self.assertFalse(any(f["rule_id"] == "DE-001" for f in data["findings"]))
        success = next(f for f in data["findings"] if f["rule_id"] == "DE-002")
        self.assertEqual(len(success["alert_ids"]), 3)
        self.assertEqual(success["priority"], "P2")
        self.assertTrue(success["advisory_only"])
        self.assertEqual(success["source_ip"], "192.0.2.80")
        benchmark = self.request("/api/detection-engineering/benchmark")
        self.assertEqual(benchmark["mode"], "labelled-demo-fixture")
        self.assertEqual(benchmark["total"], 6)
        self.assertEqual(benchmark["true_positives"], 3)
        self.assertEqual(benchmark["false_positives"], 1)
        self.assertEqual(benchmark["true_negatives"], 2)
        self.assertEqual(benchmark["false_negatives"], 0)
        self.assertEqual(self.request("/api/cases/INC-0C03")["priority"], "P2")

    def test_phase9_rule_tuning_persistence_and_safe_limits(self):
        demo = self.request("/api/alerts/sample")["content"]
        self.request("/api/alerts/import", "POST", {"content": demo, "origin": "sample"})
        path = "/api/detection-engineering/rules/DE-001"
        changed = self.request(path, "PATCH", {
            "minimum_events": 2, "window_seconds": 120,
            "suggested_priority": "P1", "enabled": True})["rule"]
        self.assertEqual(changed["minimum_events"], 2)
        self.assertEqual(changed["suggested_priority"], "P1")
        findings = self.request("/api/detection-engineering/overview")["findings"]
        self.assertTrue(any(f["rule_id"] == "DE-001" and f["priority"] == "P1"
                            for f in findings))
        # Recommendations never mutate case metadata.
        self.assertEqual(self.request("/api/cases/INC-0C03")["priority"], "P2")
        mod.init_database()
        rows = self.request("/api/detection-engineering/rules")["rules"]
        self.assertEqual(next(r for r in rows if r["id"] == "DE-001")["minimum_events"], 2)
        with self.assertRaises(HTTPError) as invalid:
            self.request(path, "PATCH", {"minimum_events": 0})
        self.assertEqual(invalid.exception.code, 400)
        with self.assertRaises(HTTPError) as invalid_type:
            self.request(path, "PATCH", {"enabled": "false"})
        self.assertEqual(invalid_type.exception.code, 400)
        with self.assertRaises(HTTPError) as forbidden:
            self.request(path, "PATCH", {"rule_type": "arbitrary_python"})
        self.assertEqual(forbidden.exception.code, 400)
        with self.assertRaises(HTTPError) as unknown:
            self.request("/api/detection-engineering/rules/NOT-A-RULE", "PATCH",
                         {"enabled": False})
        self.assertEqual(unknown.exception.code, 404)
        self.request(path, "PATCH", {"enabled": False})
        findings = self.request("/api/detection-engineering/overview")["findings"]
        self.assertFalse(any(f["rule_id"] == "DE-001" for f in findings))

    def test_phase8c_import_history_checkpoints_and_unchanged_data(self):
        source = self.request("/api/alerts/sample")["content"]
        result = self.request("/api/alerts/import", "POST", {
            "content": source, "origin": "sample"})
        self.assertEqual(result["imported"], 3)
        self.assertEqual(result["checkpoint"]["source_key"], "demo:built-in")
        repeated = self.request("/api/alerts/import", "POST", {
            "content": source, "origin": "sample"})
        self.assertEqual(repeated["duplicates"], 3)
        history = self.request("/api/ingestion/history")
        self.assertEqual(history["run_count"], 2)
        self.assertEqual(history["runs"][0]["imported"], 0)
        self.assertEqual(history["runs"][0]["duplicates"], 3)
        self.assertEqual(history["checkpoints"][0]["last_import_run_id"],
                         history["runs"][0]["id"])
        file_result = self.request("/api/alerts/import", "POST", {
            "content": source, "origin": "file-import",
            "source_name": "copied-alerts.json"})
        self.assertEqual(file_result["imported"], 0)
        self.assertEqual(file_result["checkpoint"]["source_key"], "file:copied-alerts.json")
        self.assertEqual(self.request("/api/alerts/imported")["total"], 3)
        mod.init_database()
        after = self.request("/api/ingestion/history")
        self.assertEqual(after["run_count"], 3)
        self.assertEqual(len(after["checkpoints"]), 2)
        with self.assertRaises(HTTPError) as malformed:
            self.request("/api/alerts/import", "POST", {
                "content": '{"broken"', "origin": "file-import", "source_name": "bad.json"})
        self.assertEqual(malformed.exception.code, 400)
        self.assertEqual(self.request("/api/ingestion/history")["run_count"], 3)

    def test_phase8c_correlated_ip_and_readiness_offline(self):
        source = self.request("/api/alerts/sample")["content"]
        self.request("/api/alerts/import", "POST", {"content": source, "origin": "sample"})
        result = self.request("/api/ingestion/correlation")
        self.assertEqual(result["total_groups"], 1)
        group = result["groups"][0]
        self.assertEqual(group["source_ip"], "192.0.2.80")
        self.assertEqual(group["total_alerts"], 3)
        self.assertEqual(group["max_rule_level"], 10)
        self.assertEqual(group["accounts"], ["demo-admin"])
        correlated = self.request("/api/ingestion/correlation?ip=192.0.2.80")
        self.assertEqual(correlated["groups"][0]["total_alerts"], 3)
        with self.assertRaises(HTTPError) as invalid:
            self.request("/api/ingestion/correlation?ip=bad-ip")
        self.assertEqual(invalid.exception.code, 400)
        readiness = self.request("/api/ingestion/manager-readiness")
        self.assertFalse(readiness["connection_enabled"])
        self.assertEqual(readiness["network_requests_performed"], 0)
        self.assertNotIn("manager_host", readiness)
        self.assertNotIn("token", readiness)
        self.request("/api/alerts/imported/1/link", "POST", {
            "incident_id": "INC-0C03",
            "justification": "Correlating an imported demo alert with this lab case."})
        group2 = self.request("/api/ingestion/correlation")["groups"][0]
        self.assertEqual(group2["linked_incidents"], ["INC-0C03"])

    def test_phase8b_alert_drilldown_manual_link_report_and_csv(self):
        result = self.request("/api/alerts/sample")
        self.request("/api/alerts/import", "POST",
                     {"content": result["content"], "origin": "sample"})
        detail = self.request("/api/alerts/imported/1")
        self.assertEqual(detail["rule_id"], "5710")
        self.assertEqual(detail["raw_alert"]["id"], "demo-0001")
        self.assertEqual(detail["linked_incidents"], [])
        link = self.request("/api/alerts/imported/1/link", "POST", {
            "incident_id": "INC-0C03",
            "justification": "This illustrative SSH event belongs to the same lab investigation.",
            "actor": "Lab analyst"
        })["link"]
        self.assertEqual(link["imported_alert_id"], 1)
        linked = self.request("/api/cases/INC-0C03/imported-alerts")["alerts"]
        self.assertEqual(len(linked), 1)
        self.assertEqual(linked[0]["actor"], "Lab analyst")
        self.assertEqual(self.request("/api/cases/INC-0C03")["linked_imported_alerts"][0]["id"], 1)
        self.assertEqual(self.request("/api/alerts/imported/1")["linked_incidents"][0]["incident_id"], "INC-0C03")
        self.assertTrue(any(a["action"] == "Imported alert linked" for a in
                            self.request("/api/cases/INC-0C03")["activity"]))
        with urlopen(self.base + "/reports/INC-0C03", timeout=5) as response:
            report = response.read().decode("utf-8")
        self.assertIn("Analyst-linked imported alerts", report)
        self.assertIn("This illustrative SSH event", report)
        with urlopen(self.base + "/api/alerts/imported.csv", timeout=5) as response:
            csv_data = response.read().decode("utf-8-sig")
        self.assertIn("demo-0001", csv_data)
        mod.init_database()
        self.assertEqual(len(self.request("/api/cases/INC-0C03/imported-alerts")["alerts"]), 1)

    def test_phase8b_reject_duplicate_short_reason_closed_and_missing_alert(self):
        sample = self.request("/api/alerts/sample")
        self.request("/api/alerts/import", "POST",
                     {"content": sample["content"], "origin": "sample"})
        path = "/api/alerts/imported/2/link"
        good = {"incident_id": "INC-0C03",
                "justification": "This simulated record relates to the current case."}
        with self.assertRaises(HTTPError) as short:
            self.request(path, "POST", dict(good, justification="brief"))
        self.assertEqual(short.exception.code, 400)
        self.request(path, "POST", good)
        with self.assertRaises(HTTPError) as duplicate:
            self.request(path, "POST", good)
        self.assertEqual(duplicate.exception.code, 400)
        with self.assertRaises(HTTPError) as unknown:
            self.request("/api/alerts/imported/999/link", "POST", good)
        self.assertEqual(unknown.exception.code, 404)
        with self.assertRaises(HTTPError) as badcase:
            self.request(path, "POST", dict(good, incident_id="INC-9999"))
        self.assertEqual(badcase.exception.code, 404)
        with mod.connect() as db:
            db.execute("UPDATE incidents SET status='Closed' WHERE id='INC-0C03'")
        with self.assertRaises(HTTPError) as closed:
            self.request("/api/alerts/imported/3/link", "POST", good)
        self.assertEqual(closed.exception.code, 400)
        with self.assertRaises(HTTPError) as missingdetail:
            self.request("/api/alerts/imported/999")
        self.assertEqual(missingdetail.exception.code, 404)

    def test_phase8_offline_wazuh_import_dedup_and_persistence(self):
        route = "/api/alerts/import"
        sample = self.request("/api/alerts/sample")
        self.assertEqual(sample["mode"], "sample")
        imported = self.request(route, "POST", {"content": sample["content"], "origin": "sample"})
        self.assertEqual(imported["received"], 3)
        self.assertEqual(imported["imported"], 3)
        self.assertEqual(imported["duplicates"], 0)
        listing = self.request("/api/alerts/imported")
        self.assertEqual(listing["total"], 3)
        self.assertTrue(all(item["origin"] == "sample" for item in listing["alerts"]))
        self.assertNotIn("raw_json", listing["alerts"][0])
        self.assertEqual(listing["alerts"][0]["source_ip"], "192.0.2.80")
        self.assertEqual(listing["alerts"][0]["mitre_ids"], ["T1078"])
        again = self.request(route, "POST", {"content": sample["content"], "origin": "sample"})
        self.assertEqual(again["imported"], 0)
        self.assertEqual(again["duplicates"], 3)
        mod.init_database()
        self.assertEqual(self.request("/api/alerts/imported?ip=192.0.2.80")["total"], 3)
        self.assertEqual(self.request("/api/alerts/imported?ip=192.0.2.81")["total"], 0)
        with self.assertRaises(HTTPError) as invalid_ip:
            self.request("/api/alerts/imported?ip=not-an-address")
        self.assertEqual(invalid_ip.exception.code, 400)
        # Existing synthetic cases and evidence records remain separate.
        self.assertEqual(len(self.request("/api/cases")["cases"]), 1)

    def test_phase8_import_ndjson_atomic_validation_and_source(self):
        base = {
            "timestamp": "2026-12-01T12:00:00+00:00",
            "id": "wazuh-01",
            "rule": {"id": "5710", "level": 8, "description": "SSH failures",
                     "mitre": {"id": ["T1110"]}},
            "agent": {"id": "001", "name": "linux-lab"},
            "data": {"srcip": "198.51.100.15", "srcuser": "student"}
        }
        second = json.loads(json.dumps(base))
        second["id"] = "wazuh-02"
        text = json.dumps(base) + "\n" + json.dumps(second) + "\n"
        imported = self.request("/api/alerts/import", "POST",
                                {"content": text, "origin": "file-import"})
        self.assertEqual(imported["imported"], 2)
        alerts = self.request("/api/alerts/imported")["alerts"]
        self.assertTrue(all(a["origin"] == "file-import" for a in alerts))
        self.assertEqual(alerts[0]["rule_level"], 8)
        bad = json.loads(json.dumps(second))
        bad["id"] = "bad-one"
        bad["rule"]["level"] = "high"
        valid_new = json.loads(json.dumps(base))
        valid_new["id"] = "valid-but-should-not-insert"
        with self.assertRaises(HTTPError) as failure:
            self.request("/api/alerts/import", "POST",
                         {"content": json.dumps([valid_new, bad]), "origin": "file-import"})
        self.assertEqual(failure.exception.code, 400)
        self.assertEqual(self.request("/api/alerts/imported")["total"], 2)
        with self.assertRaises(HTTPError) as source:
            self.request("/api/alerts/import", "POST",
                         {"content": json.dumps([base]), "origin": "live"})
        self.assertEqual(source.exception.code, 400)
        with self.assertRaises(HTTPError) as malformed:
            self.request("/api/alerts/import", "POST",
                         {"content": '{"not": "closed"', "origin": "file-import"})
        self.assertEqual(malformed.exception.code, 400)

    def test_phase7_ip_correlation_timeline_and_mitre(self):
        data = {
            "versions": {"v2": {"cases": [
                {"id": "C03", "name": "Brute force", "desc": "Test case",
                 "malicious": True, "tech": ["T1110.001", "T1078"],
                 "alerts": [{"rule": 100102, "event_id": "E00002",
                             "level": 10, "desc": "Brute force", "ip": "203.0.113.50",
                             "mitre": ["T1110.001"]}]}
            ]}},
            "event_records": [
                {"case": "C03", "@timestamp": "2026-11-24T10:00:00Z",
                 "event": {"id": "E00001", "action": "signin", "outcome": "failure"},
                 "user": {"name": "j.okafor"}, "source": {"ip": "203.0.113.50",
                 "geo": {"country_iso_code": "RU", "city": "Moscow"}},
                 "user_agent": {"name": "python-requests"}},
                {"case": "C03", "@timestamp": "2026-11-24T10:00:08Z",
                 "event": {"id": "E00002", "action": "signin", "outcome": "success"},
                 "user": {"name": "j.okafor"}, "source": {"ip": "203.0.113.50",
                 "geo": {"country_iso_code": "RU", "city": "Moscow"}},
                 "user_agent": {"name": "python-requests"}},
                {"case": "C00", "@timestamp": "2026-11-24T09:00:00Z",
                 "event": {"id": "E00003", "action": "signin", "outcome": "failure"},
                 "user": {"name": "a.bello"}, "source": {"ip": "203.0.113.50",
                 "geo": {"country_iso_code": "GB", "city": "London"}},
                 "user_agent": {"name": "Chrome"}}
            ]
        }
        mod.RESULTS.write_text(json.dumps(data), encoding="utf-8")
        base = "/api/cases/INC-0C03/investigation"
        result = self.request(base)
        self.assertEqual(result["total_case_events"], 2)
        self.assertEqual(result["correlation"]["matched_events"], 2)
        self.assertEqual(result["timeline"][1]["alerts"][0]["rule"], 100102)
        self.assertTrue(any(t["id"] == "T1110.001" for t in result["techniques"]))
        correlated = self.request(base + "?ip=203.0.113.50")
        self.assertEqual(correlated["correlation"]["matched_events"], 3)
        self.assertEqual(correlated["correlation"]["related_cases"], ["C00", "C03"])
        self.assertEqual(correlated["timeline"][0]["event_id"], "E00003")
        with self.assertRaises(HTTPError) as invalid:
            self.request(base + "?ip=not-an-ip")
        self.assertEqual(invalid.exception.code, 400)

    def test_phase7_analyst_findings_evidence_validation_and_audit(self):
        route = "/api/cases/INC-0C03"
        posted = self.request(route + "/evidence", "POST", {
            "kind": "Text", "filename": "finding-note.txt",
            "content": "Synthetic authentication log"
        })
        evidence_id = posted["evidence"]["id"]
        payload = {
            "verdict": "Confirmed malicious",
            "narrative": "Simulated password guessing sequence and success confirmed in lab.",
            "evidence_refs": [evidence_id],
            "analyst": "Lab analyst"
        }
        finding = self.request(route + "/findings", "POST", payload)["finding"]
        self.assertEqual(finding["evidence_refs"], [evidence_id])
        self.assertEqual(self.request(route + "/findings")["findings"][0]["verdict"],
                         "Confirmed malicious")
        self.assertEqual(self.request(route)["findings"][0]["id"], finding["id"])
        self.assertTrue(any(a["action"] == "Finding recorded" for a in
                            self.request(route)["activity"]))
        mod.init_database()
        self.assertEqual(self.request(route)["findings"][0]["narrative"], payload["narrative"])
        with self.assertRaises(HTTPError) as bad_evidence:
            self.request(route + "/findings", "POST",
                         dict(payload, evidence_refs=[evidence_id + 999]))
        self.assertEqual(bad_evidence.exception.code, 400)
        with self.assertRaises(HTTPError) as bad_verdict:
            self.request(route + "/findings", "POST",
                         dict(payload, verdict="Automatically compromised"))
        self.assertEqual(bad_verdict.exception.code, 400)
        with mod.connect() as db:
            db.execute("UPDATE incidents SET status='Closed' WHERE id='INC-0C03'")
        with self.assertRaises(HTTPError) as closed:
            self.request(route + "/findings", "POST", payload)
        self.assertEqual(closed.exception.code, 400)

    def test_evidence_registration_integrity_and_download(self):
        incident_id = "INC-0C03"
        content = '{"event_id":"E-42","event":"failed_login","ip":"192.0.2.42"}'
        result = self.request("/api/cases/" + incident_id + "/evidence", "POST", {
            "kind": "JSON", "filename": "signin-42.json",
            "source_ip": "192.0.2.42", "event_id": "E-42",
            "captured_at": "2026-11-30T21:30:00+00:00",
            "description": "Simulated login investigation evidence",
            "content": content
        })
        evidence_id = result["evidence"]["id"]
        self.assertEqual(result["evidence"]["byte_size"], len(content.encode("utf-8")))
        self.assertNotIn("payload", result["evidence"])
        path = "/api/cases/" + incident_id + "/evidence/" + str(evidence_id)
        listed = self.request("/api/cases/" + incident_id + "/evidence")
        self.assertEqual(len(listed["evidence"]), 1)
        self.assertTrue(self.request(path + "/verify")["verified"])
        with urlopen(self.base + path + "/download", timeout=5) as response:
            self.assertEqual(response.read(), content.encode("utf-8"))
            self.assertEqual(response.headers.get_content_type(), "application/octet-stream")
        self.assertTrue(any(a["action"] == "Evidence added" for a in
                            self.request("/api/cases/" + incident_id)["activity"]))
        mod.init_database()
        self.assertTrue(self.request(path + "/verify")["verified"])
        # Detect a changed payload without changing its original digest.
        with mod.connect() as db:
            db.execute("UPDATE evidence SET payload=? WHERE id=?", (b"altered", evidence_id))
        self.assertFalse(self.request(path + "/verify")["verified"])

    def test_binary_evidence_and_cross_incident_isolation(self):
        import base64
        payload = bytes([0, 1, 2, 255, 254, 42])
        posted = self.request("/api/cases/INC-0C03/evidence", "POST", {
            "kind": "File", "filename": "sample.bin",
            "content_base64": base64.b64encode(payload).decode("ascii")
        })
        eid = posted["evidence"]["id"]
        with urlopen(self.base + "/api/cases/INC-0C03/evidence/" + str(eid) + "/download", timeout=5) as response:
            self.assertEqual(response.read(), payload)
        # Evidence identifiers cannot be used with another incident's path.
        with mod.connect() as db:
            db.execute("""INSERT INTO incidents
                (id, case_id, title, severity, status, created_at, updated_at)
                VALUES ('INC-0C04', 'C04', 'Another case', 'Medium', 'New', ?, ?)""",
                (mod.now(), mod.now()))
        self.assertEqual(self.request("/api/cases/INC-0C04/evidence")["evidence"], [])
        with self.assertRaises(HTTPError) as error:
            self.request("/api/cases/INC-0C04/evidence/" + str(eid) + "/verify")
        self.assertEqual(error.exception.code, 404)

    def test_evidence_validation_and_closed_restriction(self):
        path = "/api/cases/INC-0C03/evidence"
        example = {"kind": "Log", "filename": "auth.log", "content": "fail login"}
        with self.assertRaises(HTTPError) as bad_ip:
            self.request(path, "POST", dict(example, source_ip="not-an-ip"))
        self.assertEqual(bad_ip.exception.code, 400)
        with self.assertRaises(HTTPError) as empty_payload:
            self.request(path, "POST", dict(example, content=""))
        self.assertEqual(empty_payload.exception.code, 400)
        with self.assertRaises(HTTPError) as traversal:
            self.request(path, "POST", dict(example, filename="../private.log"))
        self.assertEqual(traversal.exception.code, 400)
        with self.assertRaises(HTTPError) as missing:
            self.request("/api/cases/INC-UNKNOWN/evidence", "POST", example)
        self.assertEqual(missing.exception.code, 404)
        with mod.connect() as db:
            db.execute("UPDATE incidents SET status='Closed' WHERE id='INC-0C03'")
        with self.assertRaises(HTTPError) as closed:
            self.request(path, "POST", example)
        self.assertEqual(closed.exception.code, 400)
        self.assertEqual(self.request(path)["evidence"], [])

    def test_invalid_status_rejected(self):
        incident_id = self.request("/api/cases")["cases"][0]["id"]
        with self.assertRaises(HTTPError) as error:
            self.request("/api/cases/" + incident_id, "PATCH",
                         {"status": "Unknown"})
        self.assertEqual(error.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
