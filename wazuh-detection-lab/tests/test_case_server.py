"""Smoke tests for local SOC incident persistence and API.

Run: python -m unittest discover -s tests -v
"""
import importlib.util
import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

MODULE_PATH = Path(__file__).resolve().parents[1] / "tools" / "case_server.py"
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

    def test_invalid_status_rejected(self):
        incident_id = self.request("/api/cases")["cases"][0]["id"]
        with self.assertRaises(HTTPError) as error:
            self.request("/api/cases/" + incident_id, "PATCH",
                         {"status": "Unknown"})
        self.assertEqual(error.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
