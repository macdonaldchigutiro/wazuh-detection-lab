"""Local dashboard readiness for a separately configured read-only Wazuh Indexer collector.

Never connects to Wazuh or returns credentials. The collector is a separate,
explicit CLI that reads indexed alerts; manager API 55000 is not used for alerts.
"""
from __future__ import annotations

import ipaddress
import os


def status(env=None):
    e = os.environ if env is None else env
    host = e.get("WAZUH_MANAGER_HOST", "").strip()
    port = e.get("WAZUH_MANAGER_PORT", "55000").strip()
    token_set = bool(e.get("WAZUH_MANAGER_TOKEN", "").strip())
    errors = []
    if host:
        try:
            parsed = ipaddress.ip_address(host)
            if not (parsed.is_private or parsed.is_loopback):
                errors.append("Manager host must be a private or loopback IP address")
        except ValueError:
            errors.append("Manager host must be a literal private IPv4/IPv6 address")
    else:
        errors.append("Manager host is not configured")
    try:
        port_number = int(port)
        if not (1 <= port_number <= 65535):
            raise ValueError()
    except ValueError:
        port_number = None
        errors.append("Manager port must be in 1–65535")
    if not token_set:
        errors.append("Manager credentials are not configured")
    return {
        "mode": "offline-dashboard-with-optional-indexer-collector",
        "collector_available": True,
        "collector_automatic_sync_enabled": False,
        "connection_enabled": False,
        "network_requests_performed": 0,
        "manager_host_set": bool(host),
        "manager_host_is_private": bool(host) and not any("host" in x for x in errors),
        "manager_port": port_number,
        "token_present": token_set,
        "tls_verification_required": True,
        "readiness": "manager-api-configuration-incomplete" if errors else "manager-api-config-present-indexer-separately-configured",
        "checks": errors,
        "next_steps": [
            "Install a Wazuh manager on an isolated trusted LAN or VM",
            "Verify HTTPS certificate identity and use a least-privileged read-only account",
            "Configure WAZUH_INDEXER_* variables for the separate read-only Indexer collector",
            "Run python tools/wazuh_collector.py --check to verify Indexer access",
            "Run python tools/wazuh_collector.py explicitly to import alerts",
            "Keep this unauthenticated dashboard on 127.0.0.1 and never expose it publicly"
        ],
        "notice": "The dashboard does not connect automatically. A separate read-only Indexer collector exists but live connectivity is not verified. Manager API settings above do not configure the Indexer collector."
    }
