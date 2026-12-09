"""Offline tests for the opt-in Wazuh Indexer preflight (no live credentials)."""
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import wazuh_collector


class IndexerPreflightTests(unittest.TestCase):
    def test_preflight_searches_no_alerts_and_does_not_change_checkpoint(self):
        requests = []

        def fake_fetch(origin, context, environ, query):
            requests.append(query)
            return []

        with patch.object(wazuh_collector, "fetch_page", side_effect=fake_fetch):
            result = wazuh_collector.preflight(
                "https://127.0.0.1:9200", object(), {"WAZUH_INDEXER_USERNAME": "readonly"})
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["size"], 0)
        self.assertEqual(requests[0]["query"], {"match_all": {}})
        self.assertEqual(result["status"], "connected")
        self.assertEqual(result["wrote_alerts"], 0)
        self.assertIs(result["checkpoint_changed"], False)

    def test_check_cli_never_initializes_database_or_polls(self):
        output = io.StringIO()
        with patch.object(wazuh_collector, "endpoint", return_value=("https://127.0.0.1:9200", object())), \
             patch.object(wazuh_collector, "fetch_page", return_value=[]), \
             patch.object(wazuh_collector, "init_database", side_effect=AssertionError("must not touch DB")), \
             patch.object(wazuh_collector, "poll", side_effect=AssertionError("must not poll")), \
             contextlib.redirect_stdout(output):
            wazuh_collector.main(["--check"])
        self.assertEqual(json.loads(output.getvalue())["status"], "connected")

    def test_preflight_propagates_connection_failure(self):
        with patch.object(wazuh_collector, "fetch_page", side_effect=ConnectionError("unreachable")):
            with self.assertRaises(ConnectionError):
                wazuh_collector.preflight("https://127.0.0.1:9200", object(), {})


if __name__ == "__main__":
    unittest.main()
