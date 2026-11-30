"""Smoke tests for local SOC incident persistence and API.

Run: python -m unittest discover -s tests -v
"""
import importlib.util
import json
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

    def test_seed_and_persistence(self):
        listing = self.request("/api/cases")
        self.assertEqual(len(listing["cases"]), 1)
        incident_id = listing["cases"][0]["id"]
        self.assertEqual(listing["cases"][0]["severity"], "High")
        self.request("/api/cases/" + incident_id, "PATCH",
                     {"status": "Investigating", "assignee": "Demo analyst"})
        self.request("/api/cases/" + incident_id + "/notes", "POST",
                     {"note": "Examined synthetic authentication events."})
        updated = self.request("/api/cases/" + incident_id)
        self.assertEqual(updated["status"], "Investigating")
        self.assertEqual(updated["assignee"], "Demo analyst")
        self.assertEqual(len(updated["activity"]), 2)
        mod.init_database()  # restart/init does not destroy existing data
        reloaded = self.request("/api/cases/" + incident_id)
        self.assertEqual(reloaded["status"], "Investigating")
        self.assertEqual(len(reloaded["activity"]), 2)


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
                     {"status": "Investigating", "assignee": "Demo analyst"})
        self.request("/api/cases/INC-0C04/notes", "POST",
                     {"note": "Review correlated sign-in failures"})
        all_history = self.request("/api/activity")
        self.assertEqual(all_history["total"], 2)
        self.assertEqual(len(self.request("/api/activity?case=INC-0C04")["entries"]), 1)
        self.assertEqual(len(self.request("/api/activity?action=Note")["entries"]), 1)
        self.assertEqual(len(self.request("/api/activity?assignee=Demo%20analyst")["entries"]), 1)
        self.assertEqual(len(self.request("/api/activity?search=correlated")["entries"]), 1)
        asc = self.request("/api/activity?sort=oldest")["entries"]
        self.assertEqual(asc[0]["action"], "Updated")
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

    def test_invalid_status_rejected(self):
        incident_id = self.request("/api/cases")["cases"][0]["id"]
        with self.assertRaises(HTTPError) as error:
            self.request("/api/cases/" + incident_id, "PATCH",
                         {"status": "Unknown"})
        self.assertEqual(error.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
