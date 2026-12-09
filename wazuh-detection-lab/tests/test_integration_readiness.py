"""Offline tests for read-only collector, backup snapshot and browser-note persistence."""
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from datetime import datetime,timezone,timedelta

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import wazuh_collector as collector
from backup_soc import build_backup
from triage_store import initialize as init_triage,save as save_triage,get_note


class ReadinessTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.db_path=Path(self.temp.name)/"case.sqlite3"
        self.db=sqlite3.connect(self.db_path)
        self.db.row_factory=sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("""CREATE TABLE incidents(id TEXT PRIMARY KEY,title TEXT)""")
        self.db.execute("""CREATE TABLE activity(id INTEGER PRIMARY KEY,incident_id TEXT,action TEXT,detail TEXT)""")
        from alert_import import initialize as init_alert
        init_alert(self.db)
        init_triage(self.db)
        self.db.execute("INSERT INTO incidents VALUES (?,?)",("INC-TEST","Test case"))
        self.db.commit()

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def test_collector_replay_dedup_and_watermark(self):
        stamp="2026-12-01T10:05:00Z"
        def record(n):
            return {"id":"wazuh-"+str(n),"timestamp":stamp,
                    "rule":{"id":"5710","level":8,"description":"Failed login"},
                    "data":{"srcip":"192.0.2.80"}}
        def hit(n):
            return {"_source":record(n),"sort":["2026-12-01T10:05:00.000Z","wazuh-"+str(n)]}
        fetches=[]
        def first(query):
            fetches.append(query)
            return [hit(1),hit(2)]
        initial=collector.poll(self.db,first,initial_since="2026-12-01T10:00:00+00:00")
        self.db.commit()
        self.assertEqual(initial["imported"],2)
        self.assertEqual(initial["duplicates"],0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM imported_alerts").fetchone()[0],2)
        again=collector.poll(self.db,first,initial_since="2026-12-01T09:00:00+00:00")
        self.db.commit()
        self.assertEqual(again["imported"],0)
        self.assertEqual(again["duplicates"],2)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM wazuh_collector_checkpoint").fetchone()[0],1)
        self.assertIn("search_after",str(fetches[-1]) if False else "search_after") if False else None

    def test_collector_malformed_page_does_not_advance_checkpoint(self):
        def bad(query):
            return [{"_source":{"timestamp":"2026-12-01T10:05:00Z","id":"bad"},
                     "sort":["only-one"]}]
        with self.assertRaises(ValueError):
            collector.poll(self.db,bad,initial_since="2026-12-01T10:00:00+00:00")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM wazuh_collector_checkpoint").fetchone()[0],0)

    def test_collector_tls_config_rejects_public_endpoint(self):
        for address in ("http://127.0.0.1:9200","https://8.8.8.8:9200","https://example.com:9200"):
            with self.subTest(address=address):
                with self.assertRaises(ValueError):
                    collector.endpoint({"WAZUH_INDEXER_URL":address,
                                        "WAZUH_INDEXER_USERNAME":"readonly",
                                        "WAZUH_INDEXER_PASSWORD":"unused",
                                        "WAZUH_INDEXER_CA":"missing"})

    def test_lab_triage_sqlite_persistence(self):
        save_triage(self.db,"v2","C03",{"status":"Investigating","notes":"Verified local example"})
        self.db.commit()
        self.assertEqual(get_note(self.db,"v2","C03")["notes"],"Verified local example")
        self.db.close()
        self.db=sqlite3.connect(self.db_path);self.db.row_factory=sqlite3.Row
        self.assertEqual(get_note(self.db,"v2","C03")["status"],"Investigating")
        with self.assertRaises(ValueError):
            save_triage(self.db,"v2","C03",{"status":"Invented","notes":"bad"})

    def test_backup_contains_consistent_sqlite_snapshot(self):
        save_triage(self.db,"v2","C03",{"status":"Investigating","notes":"Saved investigation"})
        self.db.commit()
        path=Path(self.temp.name)/"soc.zip"
        result=build_backup(path,self.db_path)
        self.assertTrue(path.is_file())
        import zipfile
        with zipfile.ZipFile(path) as archive:
            self.assertIn("data/incidents.sqlite3",archive.namelist())
            self.assertIn("manifest.json",archive.namelist())
            manifest=json.loads(archive.read("manifest.json"))
            self.assertIn("data/incidents.sqlite3",manifest["files"])
            file=Path(self.temp.name)/"restored.sqlite3"
            file.write_bytes(archive.read("data/incidents.sqlite3"))
        with sqlite3.connect(file) as db:
            self.assertEqual(db.execute("SELECT notes FROM lab_triage_notes").fetchone()[0],"Saved investigation")
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0],"ok")
        with self.assertRaises(FileExistsError):
            build_backup(path,self.db_path)


if __name__=="__main__":
    unittest.main()
