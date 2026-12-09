"""Persist synthetic triage annotations server-side, separate from incident cases."""
from __future__ import annotations
from datetime import datetime, timezone

def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS lab_triage_notes (
        version TEXT NOT NULL,
        case_id TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Open',
        notes TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL,
        PRIMARY KEY(version,case_id)
    )""")

def get_note(db,version,case_id):
    if version not in ("v1","v2") or not isinstance(case_id,str) or len(case_id)>20:
        raise ValueError("Invalid lab version or case")
    row=db.execute("SELECT * FROM lab_triage_notes WHERE version=? AND case_id=?",
                   (version,case_id)).fetchone()
    return dict(row) if row else {"version":version,"case_id":case_id,
                                  "status":"Open","notes":"","updated_at":None}

def save(db,version,case_id,payload):
    get_note(db,version,case_id)
    if not isinstance(payload,dict) or set(payload)!={"status","notes"}:
        raise ValueError("Provide status and notes")
    status,notes=payload["status"],payload["notes"]
    if status not in ("Open","Investigating","Resolved") or not isinstance(notes,str) or len(notes)>10000:
        raise ValueError("Invalid triage status or notes (max 10000 characters)")
    time=datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.execute("""INSERT INTO lab_triage_notes(version,case_id,status,notes,updated_at)
        VALUES(?,?,?,?,?) ON CONFLICT(version,case_id) DO UPDATE SET
        status=excluded.status,notes=excluded.notes,updated_at=excluded.updated_at""",
        (version,case_id,status,notes,time))
    return get_note(db,version,case_id)
