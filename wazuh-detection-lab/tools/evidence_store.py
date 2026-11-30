"""SQLite evidence registry for local, simulated SOC incidents.

Evidence payloads are immutable through the API. SHA-256 detects changes to stored
bytes, but a local administrator can alter both content and checksum: this is NOT
forensically tamper-proof storage or a chain of custody.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
import sqlite3
from datetime import datetime, timezone

MAX_BYTES = 262144  # 256 KiB for a small local portfolio lab
KINDS = {"Log", "JSON", "Text", "File"}
HEX_SHA = re.compile(r"^[a-f0-9]{64}$")


def initialize(db: sqlite3.Connection) -> None:
    db.execute("""
        CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL REFERENCES incidents(id),
            kind TEXT NOT NULL,
            filename TEXT NOT NULL,
            source_ip TEXT NOT NULL DEFAULT '',
            event_id TEXT NOT NULL DEFAULT '',
            captured_at TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            payload BLOB NOT NULL,
            sha256 TEXT NOT NULL,
            byte_size INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            actor TEXT NOT NULL DEFAULT 'Local analyst'
        )
    """)
    db.execute("CREATE INDEX IF NOT EXISTS ix_evidence_incident ON evidence(incident_id, id)")


def _text(value, label: str, limit: int, required: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(label + " must be text")
    value = value.strip()
    if len(value) > limit or (required and not value):
        raise ValueError(label + (" is required" if required and not value else f" exceeds {limit} characters"))
    return value


def prepare(body: dict) -> dict:
    allowed = {"kind", "filename", "source_ip", "event_id", "captured_at",
               "description", "content", "content_base64"}
    if not isinstance(body, dict) or set(body) - allowed:
        raise ValueError("Unsupported evidence fields")
    kind = _text(body.get("kind", ""), "Evidence type", 20, True)
    if kind not in KINDS:
        raise ValueError("Evidence type must be Log, JSON, Text or File")
    filename = _text(body.get("filename", ""), "Evidence name", 120, True)
    if any(c in filename for c in ("/", "\\", "\r", "\n", "\0")) or filename in (".", ".."):
        raise ValueError("Evidence name must not contain directory separators")
    source_ip = _text(body.get("source_ip", ""), "Source IP", 50)
    if source_ip:
        try:
            ipaddress.ip_address(source_ip)
        except ValueError as exc:
            raise ValueError("Source IP must be a valid IPv4 or IPv6 address") from exc
    event_id = _text(body.get("event_id", ""), "Event ID", 120)
    description = _text(body.get("description", ""), "Evidence description", 1500)
    captured_at = _text(body.get("captured_at", ""), "Capture time", 40)
    if captured_at:
        try:
            timestamp = datetime.fromisoformat(captured_at.replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError()
        except ValueError as exc:
            raise ValueError("Capture time must be an ISO 8601 timestamp with timezone") from exc
    has_text = "content" in body
    has_binary = "content_base64" in body
    if has_text == has_binary:
        raise ValueError("Provide exactly one of content or content_base64")
    if has_text:
        if not isinstance(body["content"], str):
            raise ValueError("Content must be text")
        payload = body["content"].encode("utf-8")
    else:
        encoded = body["content_base64"]
        if not isinstance(encoded, str) or len(encoded) > (MAX_BYTES * 4 // 3 + 8):
            raise ValueError("Base64 evidence is too large")
        try:
            payload = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Invalid base64 evidence") from exc
    if not 0 < len(payload) <= MAX_BYTES:
        raise ValueError("Evidence must be between 1 byte and 256 KiB")
    if kind == "JSON":
        import json
        try:
            json.loads(payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("JSON evidence must be valid UTF-8 JSON") from exc
    digest = hashlib.sha256(payload).hexdigest()
    return dict(kind=kind, filename=filename, source_ip=source_ip, event_id=event_id,
                captured_at=captured_at, description=description, payload=payload,
                sha256=digest, byte_size=len(payload),
                created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))


def register(db: sqlite3.Connection, incident_id: str, item: dict) -> int:
    cursor = db.execute("""
        INSERT INTO evidence
            (incident_id, kind, filename, source_ip, event_id, captured_at,
             description, payload, sha256, byte_size, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (incident_id, item["kind"], item["filename"], item["source_ip"],
         item["event_id"], item["captured_at"], item["description"],
         item["payload"], item["sha256"], item["byte_size"], item["created_at"]))
    return cursor.lastrowid


def public_record(row: sqlite3.Row) -> dict:
    d = dict(row)
    d.pop("payload", None)
    return d


def list_for_case(db: sqlite3.Connection, incident_id: str) -> list[dict]:
    return [public_record(r) for r in db.execute(
        """SELECT id, incident_id, kind, filename, source_ip, event_id,
                  captured_at, description, sha256, byte_size, created_at, actor
           FROM evidence WHERE incident_id=? ORDER BY id DESC""", (incident_id,))]


def get_record(db: sqlite3.Connection, incident_id: str, evidence_id: int):
    return db.execute("SELECT * FROM evidence WHERE incident_id=? AND id=?",
                      (incident_id, evidence_id)).fetchone()


def verify(row: sqlite3.Row) -> dict:
    actual = hashlib.sha256(bytes(row["payload"])).hexdigest()
    return dict(id=row["id"], incident_id=row["incident_id"],
                verified=actual == row["sha256"] and len(row["payload"]) == row["byte_size"],
                expected_sha256=row["sha256"], actual_sha256=actual,
                expected_size=row["byte_size"], actual_size=len(row["payload"]),
                verification="SHA-256 stored-byte comparison; not tamper-proof forensic custody")
