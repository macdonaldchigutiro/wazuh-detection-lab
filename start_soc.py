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
import os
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


def run_server(*, open_browser=True):
    # case_server.py itself binds exclusively to 127.0.0.1. Do not proxy it
    # publicly: the local incident API intentionally has no login system.
    process = subprocess.Popen([sys.executable, "-X", "utf8",
                                str(TOOLS / "case_server.py")], cwd=APP)
    try:
        # Avoid a false 'ready' message: the server is a blocking foreground job.
        print("Local SOC server starting at " + URL, flush=True)
        print("Press Ctrl+C to stop. Remote Wazuh collection is disabled.", flush=True)
        if open_browser:
            # Opening a browser does not imply the service is fully ready;
            # the server normally starts promptly on a local development machine.
            webbrowser.open(URL)
        return process.wait()
    except KeyboardInterrupt:
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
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
