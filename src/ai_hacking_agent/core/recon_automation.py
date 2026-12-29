"""Durable, opt-in passive recon scheduling and local notification outbox."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from ai_hacking_agent.models import AuthorizationRecord


MIN_INTERVAL = 300
MAX_INTERVAL = 7 * 24 * 60 * 60


def create_schedule(database, namespace, target, authorization_path, interval_seconds, consent, enabled=False):
    if not isinstance(namespace, str) or not namespace.strip() or len(namespace) > 200:
        raise ValueError("A bounded authorization/program namespace is required.")
    if not isinstance(target, str) or not target.strip() or len(target) > 253:
        raise ValueError("A bounded target is required.")
    if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, int) or not MIN_INTERVAL <= interval_seconds <= MAX_INTERVAL:
        raise ValueError(f"Schedule interval must be between {MIN_INTERVAL} seconds and 7 days.")
    path = Path(authorization_path).expanduser().resolve(strict=True)
    if not path.is_file():
        raise ValueError("Authorization path must reference a file.")
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Authorization file must contain a JSON object.")
    AuthorizationRecord.from_dict(payload)
    allowed = {"external_dns_opt_in", "external_ct_opt_in", "external_rdap_opt_in", "record_types"}
    if not isinstance(consent, dict) or set(consent) - allowed:
        raise ValueError("Schedule consent contains unsupported fields.")
    for key in ("external_dns_opt_in", "external_ct_opt_in", "external_rdap_opt_in"):
        if key in consent and consent[key] is not True:
            raise ValueError("Provider consent flags may only be explicitly true or omitted.")
    if "record_types" in consent:
        types = consent["record_types"]
        if not isinstance(types, list) or not types or len(types) > 7 or any(x not in {"A","AAAA","CNAME","MX","NS","TXT","CAA"} for x in types):
            raise ValueError("DNS record types are invalid.")
    now = datetime.now(timezone.utc).isoformat()
    schedule_id = str(uuid4())
    with database.connect() as db:
        db.execute("""INSERT INTO recon_schedules
            (schedule_id,namespace,target,authorization_path,interval_seconds,enabled,consent_json,
             next_run_at,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (schedule_id, namespace.strip(), target.strip(), str(path), interval_seconds,
             int(enabled), json.dumps(consent, sort_keys=True), now, now, now))
    return {"schedule_id": schedule_id, "namespace": namespace.strip(), "target": target.strip(),
            "interval_seconds": interval_seconds, "enabled": bool(enabled), "next_run_at": now}


def list_schedules(database, namespace=None):
    with database.connect() as db:
        if namespace:
            rows = db.execute("SELECT * FROM recon_schedules WHERE namespace=? ORDER BY created_at",
                              (namespace,)).fetchall()
        else:
            rows = db.execute("SELECT * FROM recon_schedules ORDER BY created_at").fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["enabled"] = bool(item["enabled"])
        item["consent"] = json.loads(item.pop("consent_json"))
        item.pop("authorization_path", None)
        result.append(item)
    return result


def set_schedule_enabled(database, schedule_id, enabled, namespace=None):
    """Toggle one schedule; when supplied, namespace is an isolation boundary."""
    if namespace is not None and (not isinstance(namespace, str) or not namespace.strip() or len(namespace) > 200):
        raise ValueError("A valid schedule namespace is required.")
    where = "schedule_id=?"
    params = [int(bool(enabled)), datetime.now(timezone.utc).isoformat(), schedule_id]
    if namespace is not None:
        where += " AND namespace=?"
        params.append(namespace.strip())
    with database.connect() as db:
        cursor = db.execute("UPDATE recon_schedules SET enabled=?,updated_at=? WHERE " + where, params)
    return cursor.rowcount == 1


def run_due_schedules(orchestrator, limit=10, now=None):
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ValueError("Due schedule limit must be between 1 and 50.")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError("Scheduler time must be timezone-aware.")
    database = orchestrator.controller.database
    with database.connect() as db:
        rows = db.execute("""SELECT * FROM recon_schedules WHERE enabled=1 AND next_run_at<=?
            ORDER BY next_run_at LIMIT ?""", (current.isoformat(), limit)).fetchall()
        # Claim due work transactionally before performing any provider requests.
        for row in rows:
            next_at = (current + timedelta(seconds=int(row["interval_seconds"]))).isoformat()
            db.execute("""UPDATE recon_schedules SET next_run_at=?,last_run_at=?,last_status='running',
                updated_at=? WHERE schedule_id=? AND enabled=1 AND next_run_at=?""",
                (next_at, current.isoformat(), current.isoformat(), row["schedule_id"], row["next_run_at"]))
    results = []
    for row in rows:
        schedule_id = row["schedule_id"]
        try:
            auth_payload = json.loads(Path(row["authorization_path"]).read_text(encoding="utf-8"))
            authorization = AuthorizationRecord.from_dict(auth_payload)
            consent = json.loads(row["consent_json"])
            outcome = orchestrator.collect_recon_intelligence(row["target"], authorization, consent)
            status = outcome.get("status", "error")
            if status == "completed":
                namespace = row["namespace"]
                events = database.list_asset_graph_events(namespace, 1000)
                with database.connect() as db:
                    for event in events:
                        db.execute("""INSERT OR IGNORE INTO recon_notifications
                            (notification_id,namespace,event_id,asset,event_type,created_at,payload_json)
                            VALUES(?,?,?,?,?,?,?)""",
                            (str(uuid4()), namespace, event["event_id"], event["asset"],
                             event["event_type"], event["changed_at"],
                             json.dumps({"scope_status": event["current"].get("scope_status"),
                                         "confidence": event["current"].get("confidence")}, sort_keys=True)))
            results.append({"schedule_id": schedule_id, "status": status, "result": outcome})
        except Exception as exc:
            results.append({"schedule_id": schedule_id, "status": "error",
                            "error_type": type(exc).__name__,
                            "reason": "Scheduled collection failed; inspect local logs."})
            status = "error"
        with database.connect() as db:
            db.execute("UPDATE recon_schedules SET last_status=?,updated_at=? WHERE schedule_id=?",
                       (status, datetime.now(timezone.utc).isoformat(), schedule_id))
    return {"claimed": len(rows), "results": results,
            "note": "Only enabled due schedules ran. Authorization and provider consent were re-read for every run."}


def list_notifications(database, namespace=None, pending_only=True, limit=200):
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("Notification limit must be between 1 and 1000.")
    where = []
    params = []
    if namespace:
        where.append("namespace=?")
        params.append(namespace)
    if pending_only:
        where.append("delivered_at IS NULL")
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    with database.connect() as db:
        rows = db.execute("SELECT * FROM recon_notifications" + clause +
                          " ORDER BY created_at DESC LIMIT ?", (*params, limit)).fetchall()
    return [dict(row) for row in rows]


def mark_notifications_delivered(database, notification_ids, namespace=None):
    """Acknowledge notifications, optionally constrained to one program namespace."""
    if not isinstance(notification_ids, list) or not 1 <= len(notification_ids) <= 500:
        raise ValueError("Provide between 1 and 500 notification IDs.")
    if namespace is not None and (not isinstance(namespace, str) or not namespace.strip() or len(namespace) > 200):
        raise ValueError("A valid notification namespace is required.")
    now = datetime.now(timezone.utc).isoformat()
    with database.connect() as db:
        changed = 0
        for item in notification_ids:
            params = [now, item]
            query = "UPDATE recon_notifications SET delivered_at=? WHERE notification_id=? AND delivered_at IS NULL"
            if namespace is not None:
                query += " AND namespace=?"
                params.append(namespace.strip())
            cursor = db.execute(query, params)
            changed += cursor.rowcount
    return {"marked_delivered": changed}


def retention(database, days=90, apply=False, now=None):
    if isinstance(days, bool) or not isinstance(days, int) or not 30 <= days <= 3650:
        raise ValueError("Notification retention must be between 30 and 3650 days.")
    current = now or datetime.now(timezone.utc)
    cutoff = (current - timedelta(days=days)).isoformat()
    with database.connect() as db:
        count = db.execute("SELECT COUNT(*) FROM recon_notifications WHERE delivered_at IS NOT NULL AND delivered_at<?",
                           (cutoff,)).fetchone()[0]
        if apply and count:
            db.execute("DELETE FROM recon_notifications WHERE delivered_at IS NOT NULL AND delivered_at<?",
                       (cutoff,))
    if apply and count:
        database.add_audit_event("recon.notification_retention",
            f"deleted_delivered_notifications={count}; retention_days={days}",
            current.isoformat())
    return {"retention_days": days, "cutoff": cutoff, "eligible_delivered_notifications": count,
            "deleted": count if apply else 0, "dry_run": not apply,
            "preserved": ["asset graph snapshots", "append-only asset change events", "findings", "audit events",
                          "pending notifications"]}
