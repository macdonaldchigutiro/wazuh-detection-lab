"""Portable launcher regression tests (no browser and no long-running server)."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
import subprocess

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("portable_soc_launcher", ROOT / "start_soc.py")
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


class PortableLauncherTests(unittest.TestCase):
    def test_platform_check_is_offline(self):
        with patch.object(launcher, "build_dashboard", side_effect=AssertionError("build must not run")), \
             patch.object(launcher, "run_server", side_effect=AssertionError("server must not run")):
            self.assertEqual(launcher.main(["--check"]), 0)

    def test_missing_project_file_fails_fast(self):
        with patch.object(launcher.Path, "is_file", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "Missing project files"):
                launcher.validate_layout()

    def test_regular_start_builds_then_launches(self):
        with patch.object(launcher, "build_dashboard") as build, \
             patch.object(launcher, "run_server", return_value=0) as run:
            self.assertEqual(launcher.main(["--no-browser"]), 0)
            build.assert_called_once_with()
            run.assert_called_once_with(open_browser=False)

    def test_build_invokes_current_python_and_real_lab(self):
        with patch.object(subprocess, "run") as run, \
             patch.object(launcher.Path, "is_file", return_value=True):
            launcher.build_dashboard()
        args, kwargs = run.call_args
        self.assertEqual(args[0][0], launcher.sys.executable)
        self.assertEqual(Path(args[0][-1]).name, "lab.py")
        self.assertTrue(kwargs["check"])


    def test_occupied_port_produces_clear_error(self):
        with patch.object(launcher.socket, "socket") as sock:
            sock.return_value.__enter__.return_value.bind.side_effect = OSError("occupied")
            with self.assertRaisesRegex(RuntimeError, "Port 8765 is already in use"):
                launcher.assert_port_available()

    def test_health_check_waits_for_expected_response(self):
        from io import BytesIO
        process = unittest.mock.Mock()
        process.poll.return_value = None
        response = BytesIO(b'{"status":"ok"}')
        response.status = 200
        with patch.object(launcher.urllib.request, "urlopen") as open_url:
            open_url.return_value.__enter__.return_value = response
            launcher.wait_for_health(process, timeout=1)
        self.assertIn("/api/health", open_url.call_args.args[0])

    def test_exited_process_is_not_reported_as_ready(self):
        process = unittest.mock.Mock()
        process.poll.return_value = 1
        process.returncode = 1
        with self.assertRaisesRegex(RuntimeError, "exited before readiness"):
            launcher.wait_for_health(process, timeout=1)

    def test_browser_only_opens_after_server_health(self):
        calls = []
        process = unittest.mock.Mock()
        process.poll.return_value = None
        process.wait.return_value = 0
        with patch.object(launcher, "assert_port_available", side_effect=lambda: calls.append("port")), \\
             patch.object(launcher.subprocess, "Popen", return_value=process), \\
             patch.object(launcher, "wait_for_health", side_effect=lambda p: calls.append("health")), \\
             patch.object(launcher.webbrowser, "open", side_effect=lambda url: calls.append("browser")):
            self.assertEqual(launcher.run_server(), 0)
        self.assertEqual(calls, ["port", "health", "browser"])

if __name__ == "__main__":
    unittest.main()
