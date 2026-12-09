"""Opt-in, read-only Wazuh Indexer collector (NOT the Wazuh Manager REST API).

Runs as a separate CLI process, never from the unauthenticated dashboard.
Require trusted CA, credentials via environment, and a private/tunnel IP endpoint.
Uses stable timestamp + Wazuh alert ID sort, search_after pagination, overlapping
watermarks, SQLite transactions, and imported-alert hash deduplication.
Requires the indexer 'id' field to be sortable keyword; fail closed otherwise.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import ssl
import sys
import urllib.request
from urllib.parse import urlsplit

from alert_import import import_text
from case_server import connect, init_database

SOURCE = "wazuh-indexer-readonly"
MAX_PAGE = 100
OVERLAP_SECONDS = 600
MAX_PAGES = 100
INDEX_PATTERN = "wazuh-alerts-*"


def endpoint(environ):
    raw = environ.get("WAZUH_INDEXER_URL", "").strip()
    parsed = urlsplit(raw)
    if parsed.scheme != "https" or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("WAZUH_INDEXER_URL must be an HTTPS origin only, with no credentials, path or query")
    try:
        host = ipaddress.ip_address(parsed.hostname or "")
    except ValueError as exc:
        raise ValueError("Use a private IP or 127.0.0.1 SSH tunnel, not a public hostname") from exc
    if not (host.is_private or host.is_loopback):
        raise ValueError("Public Wazuh Indexer API addresses are not permitted")
    if not environ.get("WAZUH_INDEXER_USERNAME") or not environ.get("WAZUH_INDEXER_PASSWORD"):
        raise ValueError("Read-only indexer username/password are required as environment variables")
    ca = Path(environ.get("WAZUH_INDEXER_CA", ""))
    if not ca.is_file():
        raise ValueError("WAZUH_INDEXER_CA must point to an existing trusted CA certificate")
    # Explicit CA and hostname verification; no TLS bypass option.
    ctx = ssl.create_default_context(cafile=str(ca))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return raw.rstrip("/"), ctx


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS wazuh_collector_checkpoint (
        source_key TEXT PRIMARY KEY,
        watermark TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        last_received INTEGER NOT NULL DEFAULT 0,
        last_imported INTEGER NOT NULL DEFAULT 0
    )""")


def _utc_timestamp(value):
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Wazuh alert timestamp must contain a timezone")
    return dt.astimezone(timezone.utc)


def _body(watermark, after):
    cutoff = _utc_timestamp(watermark) - timedelta(seconds=OVERLAP_SECONDS)
    return {
        "size": MAX_PAGE,
        "track_total_hits": False,
        "query": {"range": {"timestamp": {"gte": cutoff.isoformat()}}},
        "sort": [{"timestamp": {"order": "asc"}}, {"id": {"order": "asc", "unmapped_type": "keyword"}}],
        "_source": True,
        **({"search_after": after} if after else {})
    }


def fetch_page(url, ctx, environ, query):
    url = url + "/" + INDEX_PATTERN + "/_search"
    credentials = (environ["WAZUH_INDEXER_USERNAME"]+":"+environ["WAZUH_INDEXER_PASSWORD"]).encode()
    request = urllib.request.Request(
        url, data=json.dumps(query).encode("utf-8"), method="POST",
        headers={"Content-Type":"application/json", "Authorization":"Basic "+base64.b64encode(credentials).decode("ascii")})
    with urllib.request.urlopen(request, context=ctx, timeout=20) as response:
        if response.status != 200:
            raise RuntimeError("Wazuh Indexer did not return HTTP 200")
        raw = response.read(4*1024*1024+1)
    if len(raw)>4*1024*1024:
        raise ValueError("Indexer search response exceeded 4 MiB")
    data = json.loads(raw)
    if not isinstance(data,dict) or not isinstance(data.get("hits"),dict) or not isinstance(data["hits"].get("hits"),list):
        raise ValueError("Unexpected indexer search response")
    return data["hits"]["hits"]


def poll(db, fetch, *, source=SOURCE, initial_since="2026-01-01T00:00:00+00:00"):
    """Poll bounded pages; checkpoint advances only after every page succeeds.

    Re-run on error: earlier pages may have committed but duplicate hashes suppress
    duplicate records. An overlap provides limited late-indexing protection.
    """
    initialize(db)
    state = db.execute("SELECT watermark FROM wazuh_collector_checkpoint WHERE source_key=?",(source,)).fetchone()
    watermark = state["watermark"] if state else _utc_timestamp(initial_since).isoformat()
    after = None
    seen_sort = None
    received = inserted = 0
    maximum = _utc_timestamp(watermark)
    for page in range(MAX_PAGES):
        hits = fetch(_body(watermark,after))
        if not hits:break
        if len(hits)>MAX_PAGE:raise ValueError("Indexer returned too many results")
        records = []
        for hit in hits:
            if not isinstance(hit,dict) or not isinstance(hit.get("_source"),dict):
                raise ValueError("Malformed indexer hit")
            order = hit.get("sort")
            if not isinstance(order,list) or len(order)!=2 or not all(isinstance(x,(str,int,float)) for x in order):
                raise ValueError("Indexer must return two-field timestamp/id sort")
            if seen_sort is not None and tuple(map(str,order)) <= tuple(map(str,seen_sort)):
                raise ValueError("Indexer pages were not ordered consistently")
            seen_sort = order
            record=hit["_source"]
            if not isinstance(record.get("id"),(str,int)):
                raise ValueError("Wazuh alert is missing ID")
            timestamp=_utc_timestamp(record.get("timestamp",record.get("@timestamp","")))
            if timestamp>maximum:maximum=timestamp
            records.append(record)
        if records:
            result=import_text(db,json.dumps(records),origin="manager-readonly",source_name="wazuh-indexer")
            received += result["received"];inserted += result["imported"]
        after=seen_sort
        if len(hits)<MAX_PAGE:break
    else:
        raise RuntimeError("Page limit reached; checkpoint unchanged. Reduce initial range or repeat with more capacity.")
    db.execute("""INSERT INTO wazuh_collector_checkpoint(source_key,watermark,updated_at,last_received,last_imported)
       VALUES(?,?,?,?,?) ON CONFLICT(source_key) DO UPDATE SET
       watermark=excluded.watermark,updated_at=excluded.updated_at,
       last_received=excluded.last_received,last_imported=excluded.last_imported""",
       (source,maximum.isoformat(),datetime.now(timezone.utc).isoformat(timespec="seconds"),received,inserted))
    return {"mode":"read-only-indexer","received":received,"imported":inserted,"duplicates":received-inserted,
            "watermark":maximum.isoformat(),"overlap_seconds":OVERLAP_SECONDS}


def preflight(origin, ctx, env):
    """Check TLS, authentication and index search permissions without reading alerts.

    This uses a read-only zero-hit _search request and does not open SQLite,
    change a checkpoint or save sensitive credentials.
    """
    fetch_page(origin, ctx, env, {
        "size": 0,
        "track_total_hits": False,
        "query": {"match_all": {}}
    })
    return {
        "status": "connected",
        "mode": "read-only-indexer",
        "index_pattern": INDEX_PATTERN,
        "wrote_alerts": 0,
        "checkpoint_changed": False,
        "next_step": "Run without --check to import indexed alerts."
    }


def main(argv=None):
    # Explicit CLI invocation only. Never run automatically during app startup.
    parser = argparse.ArgumentParser(description="Optional read-only Wazuh Indexer collector")
    parser.add_argument("--check", action="store_true",
                        help="Verify TLS, authentication and read-only search without importing")
    args = parser.parse_args(argv)
    env = os.environ
    origin, ctx = endpoint(env)
    if args.check:
        result = preflight(origin, ctx, env)
    else:
        init_database()
        with connect() as db:
            result = poll(db, lambda query: fetch_page(origin, ctx, env, query),
                          initial_since=env.get("WAZUH_INITIAL_SINCE", "2026-01-01T00:00:00+00:00"))
    print(json.dumps(result, indent=2))


if __name__=="__main__":
    try:main()
    except Exception as exc:
        # Never emit request headers, tokens or passwords.
        print("Collector failed; checkpoint not advanced: "+type(exc).__name__,file=sys.stderr)
        raise SystemExit(1)
