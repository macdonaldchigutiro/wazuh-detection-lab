"""Local SOC notification inbox; all entries are derived from actual SQLite events.

No SMTP integration, real email delivery, scheduled jobs, or external network calls.
"""
from __future__ import annotations

import sqlite3

MAX_ITEMS = 200

def initialize(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS notification_state (
        notification_id TEXT PRIMARY KEY,
        is_read INTEGER NOT NULL DEFAULT 0,
        is_starred INTEGER NOT NULL DEFAULT 0
    )""")


def _kind(action: str) -> tuple[str, str]:
    lowered = action.lower()
    if "escalat" in lowered:
        return ("Escalation", "High")
    if "closed" in lowered or "resolved" in lowered:
        return ("Case update", "Medium")
    if "evidence" in lowered or "alert" in lowered:
        return ("Evidence", "Medium")
    return ("Case update", "Low")


def all_items(db: sqlite3.Connection) -> list[dict]:
    items = []
    for row in db.execute("""SELECT a.id, a.incident_id, a.action, a.detail, a.actor,
                                 a.recorded_at, i.title AS incident_title
          FROM activity a LEFT JOIN incidents i ON i.id=a.incident_id
          ORDER BY a.id DESC LIMIT ?""", (MAX_ITEMS,)):
        r = dict(row)
        category, priority = _kind(r["action"])
        items.append({
            "id": f"activity-{r['id']}", "category": category, "priority": priority,
            "subject": f"{r['action']} — {r['incident_id']}",
            "detail": r["detail"], "actor": r["actor"], "timestamp": r["recorded_at"],
            "incident_id": r["incident_id"], "incident_title": r["incident_title"] or "",
            "source": "Incident activity", "delivery_status": "local-only"
        })
    for row in db.execute("""SELECT id, finding_key, verdict, reason, analyst, reviewed_at
        FROM analyst_review_history ORDER BY id DESC LIMIT ?""", (MAX_ITEMS,)):
        r = dict(row)
        items.append({
            "id": f"review-{r['id']}", "category": "Analyst review",
            "priority": "Medium" if r["verdict"] != "False positive" else "Low",
            "subject": f"Analyst verdict: {r['verdict']}",
            "detail": "Finding " + r["finding_key"] + " — " + r["reason"],
            "actor": r["analyst"], "timestamp": r["reviewed_at"],
            "incident_id": "", "incident_title": "",
            "source": "Analyst review", "delivery_status": "local-only"
        })
    for row in db.execute("""SELECT id, rule_id, changes_json, actor, changed_at
        FROM detection_rule_changes ORDER BY id DESC LIMIT ?""", (MAX_ITEMS,)):
        r = dict(row)
        items.append({
            "id": f"rule-{r['id']}", "category": "Detection rule",
            "priority": "Low", "subject": f"Detection rule updated: {r['rule_id']}",
            "detail": r["changes_json"], "actor": r["actor"], "timestamp": r["changed_at"],
            "incident_id": "", "incident_title": "",
            "source": "Rule tuning audit", "delivery_status": "local-only"
        })
    items.sort(key=lambda v: (v["timestamp"], v["id"]), reverse=True)
    items = items[:MAX_ITEMS]
    preferences = {r["notification_id"]: dict(r)
                   for r in db.execute("SELECT * FROM notification_state")}
    for item in items:
        state = preferences.get(item["id"], {})
        item["is_read"] = bool(state.get("is_read", 0))
        item["is_starred"] = bool(state.get("is_starred", 0))
    return items


def listing(db: sqlite3.Connection) -> dict:
    items = all_items(db)
    return {
        "mode": "local-notifications",
        "items": items, "total": len(items),
        "unread": sum(not x["is_read"] for x in items),
        "starred": sum(x["is_starred"] for x in items),
        "linked_to_incidents": sum(bool(x["incident_id"]) for x in items),
        "disclaimer": "Local SOC activity inbox, not email. Nothing has been sent or queued for delivery; no SMTP account is configured."
    }


def set_state(db: sqlite3.Connection, notification_id: str, payload: dict) -> dict:
    if not isinstance(notification_id, str) or len(notification_id) > 80:
        raise ValueError("Invalid notification ID")
    if not isinstance(payload, dict) or not payload or set(payload) - {"is_read", "is_starred"}:
        raise ValueError("Provide is_read and/or is_starred")
    if any(type(value) is not bool for value in payload.values()):
        raise ValueError("Notification state values must be boolean")
    if notification_id not in {n["id"] for n in all_items(db)}:
        raise LookupError("Notification does not exist")
    existing = db.execute("SELECT is_read,is_starred FROM notification_state WHERE notification_id=?",
                          (notification_id,)).fetchone()
    state = {"is_read": bool(existing["is_read"]) if existing else False,
             "is_starred": bool(existing["is_starred"]) if existing else False}
    state.update(payload)
    db.execute("""INSERT INTO notification_state(notification_id,is_read,is_starred)
          VALUES (?,?,?) ON CONFLICT(notification_id)
          DO UPDATE SET is_read=excluded.is_read,is_starred=excluded.is_starred""",
          (notification_id,int(state["is_read"]),int(state["is_starred"])))
    return {"id": notification_id, **state}
