"""Contract tests for the opt-in read-only Wazuh Indexer collector.

Run from the inner project folder:
    python -X utf8 -m unittest discover -s tests -v
No Wazuh instance, credentials or internet connection is needed.
"""
import json
import sqlite3
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import wazuh_collector as collector


def hit(alert_id, timestamp="2026-12-09T12:00:00Z"):
    return {
        "sort": [timestamp, alert_id],
        "_source": {
            "id": alert_id, "timestamp": timestamp,
            "rule": {"id": "5710", "level": 8, "description": "Test login failure"}
        },
    }


class CollectorContractTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)

    def checkpoint(self):
        row = self.db.execute(
            "SELECT watermark, last_received, last_imported "
            "FROM wazuh_collector_checkpoint WHERE source_key=?",
            (collector.SOURCE,),
        ).fetchone()
        return tuple(row) if row else None

    def test_initial_poll_and_retry_preserve_checkpoint_and_deduplicate(self):
        stored = set()

        def fake_import(_db, content, **kwargs):
            records = json.loads(content)
            inserted = 0
            for record in records:
                if record["id"] not in stored:
                    stored.add(record["id"])
                    inserted += 1
            return {"received": len(records), "imported": inserted}

        with patch.object(collector, "import_text", side_effect=fake_import):
            first = collector.poll(self.db, lambda query: [hit("a-001")],
                                   initial_since="2026-12-09T11:00:00Z")
            self.assertEqual((first["received"], first["imported"]), (1, 1))
            self.assertEqual(len(stored), 1)
            second = collector.poll(self.db, lambda query: [hit("a-001")],
                                    initial_since="2026-12-09T11:00:00Z")
            self.assertEqual((second["received"], second["imported"], second["duplicates"]),
                             (1, 0, 1))
            self.assertEqual(len(stored), 1)
            self.assertEqual(self.checkpoint()[1:], (1, 0))

    def test_failed_poll_does_not_advance_checkpoint(self):
        collector.initialize(self.db)
        before = self.checkpoint()

        def fail(_query):
            raise ConnectionError("Offline test interruption")

        with self.assertRaises(ConnectionError):
            collector.poll(self.db, fail, initial_since="2026-12-09T11:00:00Z")
        self.assertEqual(self.checkpoint(), before)

    def test_malformed_indexer_hit_does_not_advance_checkpoint(self):
        with self.assertRaisesRegex(ValueError, "timestamp/id sort"):
            collector.poll(self.db, lambda query: [{"_source": hit("a")["_source"]}],
                           initial_since="2026-12-09T11:00:00Z")
        self.assertIsNone(self.checkpoint())

    def test_query_is_read_only_and_has_overlap(self):
        query = collector._body("2026-12-09T12:00:00+00:00", None)
        self.assertNotIn("search_after", query)
        self.assertEqual(query["query"]["range"]["timestamp"]["gte"],
                         "2026-12-09T11:50:00+00:00")
        self.assertEqual(query["size"], collector.MAX_PAGE)

    def test_public_or_insecure_endpoints_are_rejected(self):
        for url in ("http://127.0.0.1:9200", "https://8.8.8.8:9200",
                    "https://example.com:9200", "https://admin:secret@127.0.0.1:9200"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                collector.endpoint({"WAZUH_INDEXER_URL": url})


if __name__ == "__main__":
    unittest.main()
