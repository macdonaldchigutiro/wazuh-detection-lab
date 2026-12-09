#!/usr/bin/env python3
"""Portable launcher for the local Wazuh SOC portfolio application.

Run from any directory:
    python start_soc.py --check
    python start_soc.py

Uses only the standard library. Wazuh Indexer collection remains an explicit,
separate CLI: launching the dashboard never connects to a remote server.
"""
from __future__ import annotations

import argparse
import json
import socket
import time
from pathlib import Path
import subprocess
import sys
import urllib.request
import webbrowser

ROOT = Path(__file__).resolve().parent
APP = ROOT / "wazuh-detection-lab"
TOOLS = APP / "tools"
DASHBOARD = APP / "dashboard" / "index.html"
URL = "http://127.0.0.1:8765/dashboard"


def validate_layout():
    required = [
        TOOLS / "lab.py", TOOLS / "case_server.py",
        TOOLS / "alert_import.py", TOOLS / "wazuh_collector.py",
        APP / "dashboard" / "template.html",
        APP / "dashboard" / "case_manager.html",
    ]
    missing = [str(p.relative_to(ROOT)) for p in required if not p.is_file()]
    if missing:
        raise RuntimeError("Missing project files: " + ", ".join(missing))
    if sys.version_info < (3, 10):
        raise RuntimeError("Python 3.10 or newer is required")
    return {"python": sys.version.split()[0], "os": sys.platform,
            "project": str(ROOT), "mode": "offline-local",
            "wazuh_network_connection": False}


def build_dashboard():
    subprocess.run([sys.executable, "-X", "utf8", str(TOOLS / "lab.py")],
                   cwd=APP, check=True)
    if not DASHBOARD.is_file():
        raise RuntimeError("Dashboard was not generated")


def assert_port_available():
    """Fail rather than attaching to or terminating an unrelated process."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("127.0.0.1", 8765))
        except OSError as exc:
            raise RuntimeError(
                "Port 8765 is already in use. Stop the existing SOC server "
                "or other listener before launching a new instance."
            ) from exc


def wait_for_health(process, *, timeout=15):
    """Wait for the local case server, never reporting an unrelated process ready."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"SOC server exited before readiness (code {process.returncode})")
        try:
            with urllib.request.urlopen(
                "http://127.0.0.1:8765/api/health", timeout=1
            ) as response:
                data = json.load(response)
                if response.status == 200 and data.get("status") == "ok":
                    return
        except (OSError, ValueError, TimeoutError):
            pass
        time.sleep(0.2)
    raise RuntimeError("SOC server did not become healthy within 15 seconds")


def run_server(*, open_browser=True):
    # Local-only, unauthenticated lab: never expose this endpoint externally.
    assert_port_available()
    process = subprocess.Popen([sys.executable, "-X", "utf8",
                                str(TOOLS / "case_server.py")], cwd=APP)
    try:
        print("Checking local SOC server health...", flush=True)
        wait_for_health(process)
        print("SOC SYSTEM READY: " + URL, flush=True)
        print("Press Ctrl+C to stop. Remote Wazuh collection is disabled.", flush=True)
        if open_browser:
            webbrowser.open(URL)
        return process.wait()
    except KeyboardInterrupt:
        return 0
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Cross-platform Wazuh SOC local launcher")
    parser.add_argument("--check", action="store_true",
                        help="Check local Python and project layout; do not start a server")
    parser.add_argument("--no-browser", action="store_true",
                        help="Do not automatically open a browser tab")
    args = parser.parse_args(argv)
    info = validate_layout()
    print(f"Compatible Python {info['python']} on {info['os']}; project: {info['project']}")
    if args.check:
        print("Local prerequisites OK. No services started and no network requests made.")
        return 0
    build_dashboard()
    return run_server(open_browser=not args.no_browser)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        print(f"SOC launch failed: {exc}", file=sys.stderr)
        sys.exit(1)
