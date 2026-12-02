"""Phase 8C: non-networking future Wazuh manager connection readiness.

No outbound connection, credentials in responses, credential persistence, or
automatic syncing. Transport design must be separately implemented and reviewed.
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
        "mode": "offline-only",
        "connection_enabled": False,
        "network_requests_performed": 0,
        "manager_host_set": bool(host),
        "manager_host_is_private": bool(host) and not any("host" in x for x in errors),
        "manager_port": port_number,
        "token_present": token_set,
        "tls_verification_required": True,
        "readiness": "configuration-incomplete" if errors else "configuration-present-transport-not-implemented",
        "checks": errors,
        "next_steps": [
            "Install a Wazuh manager on an isolated trusted LAN or VM",
            "Verify HTTPS certificate identity and use a least-privileged read-only account",
            "Build a separate read-only collector with bounded polling and cursor recovery",
            "Keep this unauthenticated dashboard on 127.0.0.1 and never expose it publicly"
        ],
        "notice": "No manager integration exists yet. Neither host nor credentials are returned."
    }
