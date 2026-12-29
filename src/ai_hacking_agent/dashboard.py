"""Read-only local dashboard bound exclusively to loopback."""
import json
import os
import hmac
import re
from datetime import datetime, timezone
import socket
import sqlite3
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ai_hacking_agent.config import database_path
from ai_hacking_agent.core.controller import MasterController
from ai_hacking_agent.core.orchestrator import Orchestrator

def build_recon_dashboard_data(database, namespace: str) -> dict:
    """Return a bounded, read-only, privacy-minimized recon view for one namespace."""
    from ai_hacking_agent.core.recon_automation import list_notifications, list_schedules
    if not isinstance(namespace, str) or not namespace.strip() or len(namespace) > 200:
        raise ValueError("A valid authorization/program namespace is required.")
    namespace = namespace.strip()
    assets = database.list_asset_graph(namespace, 500)
    events = database.list_asset_graph_events(namespace, 200)
    edges = database.list_asset_graph_edges(namespace, 1000)
    schedules = list_schedules(database, namespace)[:100]
    notifications = list_notifications(database, namespace, pending_only=False, limit=200)
    with database.connect() as db:
        providers = db.execute("""SELECT provider,next_allowed_at,consecutive_failures,
            circuit_open_until,last_status,updated_at FROM recon_provider_state
            WHERE namespace=? ORDER BY provider""", (namespace,)).fetchall()
    provider_items = []
    for row in providers:
        item = dict(row)
        item["health"] = ("circuit_open" if item["circuit_open_until"] else
                          "cooldown" if item["next_allowed_at"] and item["last_status"] != "completed"
                          else "ready")
        provider_items.append(item)
    notification_items = []
    for item in notifications:
        notification_items.append({
            "notification_id": item["notification_id"], "asset": item["asset"],
            "event_type": item["event_type"], "created_at": item["created_at"],
            "delivered": bool(item["delivered_at"]),
        })
    return {
        "namespace": namespace,
        "summary": {
            "assets": len(assets),
            "in_scope": sum(1 for x in assets if x.get("scope_status") == "in_scope"),
            "out_of_scope": sum(1 for x in assets if x.get("scope_status") == "out_of_scope"),
            "unverified": sum(1 for x in assets if x.get("scope_status") == "unverified"),
            "pending_notifications": sum(1 for x in notification_items if not x["delivered"]),
            "enabled_schedules": sum(1 for x in schedules if x["enabled"]),
        },
        "assets": [{
            "asset": x["asset"], "type": x["asset_type"], "role": x["role"],
            "scope_status": x["scope_status"], "authorized": x["authorized"],
            "confidence": x["confidence"], "first_seen": x["first_seen"],
            "last_observed": x["last_observed"], "sources": x["sources"],
        } for x in assets],
        "events": [{
            "event_id": x["event_id"], "asset": x["asset"],
            "event_type": x["event_type"], "changed_at": x["changed_at"],
            "scope_status": x["current"].get("scope_status"),
        } for x in events],
        "edges": edges,
        "schedules": [{
            "schedule_id": x["schedule_id"], "target": x["target"],
            "interval_seconds": x["interval_seconds"], "enabled": x["enabled"],
            "next_run_at": x["next_run_at"], "last_run_at": x["last_run_at"],
            "last_status": x["last_status"], "consent": x["consent"],
        } for x in schedules],
        "providers": provider_items,
        "notifications": notification_items,
        "read_only": True,
    }


def build_engine_dashboard_data(store_path: str | Path | None = None) -> dict:
    """Read a bounded, metadata-only projection of durable agent runs without creating the store."""
    path = Path(store_path) if store_path is not None else Path(database_path()).expanduser().with_name("agent-runs.db")
    if not path.is_file():
        return {"available": False, "summary": {"runs": 0}, "runs": [], "read_only": True}
    try:
        uri = path.expanduser().resolve().as_uri() + "?mode=ro"
        with sqlite3.connect(uri, uri=True, timeout=2) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("SELECT run_id,status,created_at,updated_at FROM agent_runs ORDER BY created_at DESC LIMIT 50").fetchall()
            runs = []
            for row in rows:
                steps = db.execute("SELECT assignment_id,agent,status,started_at,finished_at,error_type FROM agent_run_steps WHERE run_id=? ORDER BY rowid LIMIT 12", (row["run_id"],)).fetchall()
                events = db.execute("SELECT event_type,created_at FROM agent_run_events WHERE run_id=? ORDER BY event_id DESC LIMIT 100", (row["run_id"],)).fetchall()
                counts = {}
                for step in steps:
                    counts[step["status"]] = counts.get(step["status"], 0) + 1
                runs.append({"run_id": row["run_id"], "status": row["status"], "created_at": row["created_at"], "updated_at": row["updated_at"], "step_counts": counts, "steps": [dict(step) for step in steps], "events": [dict(event) for event in reversed(events)]})
    except (sqlite3.Error, OSError, ValueError):
        return {"available": False, "summary": {"runs": 0}, "runs": [], "read_only": True}
    return {"available": True, "summary": {"runs": len(runs), "running": sum(1 for run in runs if run["status"] == "running"), "completed": sum(1 for run in runs if run["status"] == "completed"), "needs_reconciliation": sum(1 for run in runs if run["status"] == "needs_reconciliation")}, "runs": runs, "read_only": True}
def build_bug_bounty_dashboard_data(master_path: str | Path | None = None,
                                    programs_root: str | Path | None = None) -> dict:
    """Read a bounded metadata-only program/queue projection without mutating stores."""
    root = Path(database_path()).expanduser().parent / "bug-bounty"
    catalog = Path(master_path) if master_path is not None else root / "master.sqlite3"
    data_root = Path(programs_root) if programs_root is not None else root / "programs"
    empty = {"available": False, "summary": {"programs": 0, "active": 0,
             "queued": 0, "running": 0, "cross_program_match_groups": 0},
             "programs": [], "read_only": True}
    if not catalog.is_file():
        return empty
    try:
        uri = catalog.expanduser().resolve().as_uri() + "?mode=ro"
        with sqlite3.connect(uri, uri=True, timeout=2) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("""SELECT program_id,name,target,state,created_at,updated_at
                FROM bounty_programs ORDER BY updated_at DESC LIMIT 100""").fetchall()
            matches = db.execute("SELECT COUNT(*) FROM cross_program_fingerprints WHERE program_count>1").fetchone()[0]
            programs = []
            for row in rows:
                item = dict(row)
                latest = db.execute("""SELECT status,started_at,finished_at FROM bounty_runs
                    WHERE program_id=? ORDER BY started_at DESC LIMIT 1""",
                    (item["program_id"],)).fetchone()
                item["run_count"] = db.execute(
                    "SELECT COUNT(*) FROM bounty_runs WHERE program_id=?", (item["program_id"],)
                ).fetchone()[0]
                item["latest_run"] = dict(latest) if latest else None
                queue_counts = {}
                queue_path = data_root / item["program_id"] / "queue.sqlite3"
                if queue_path.is_file():
                    try:
                        queue_uri = queue_path.resolve().as_uri() + "?mode=ro"
                        with sqlite3.connect(queue_uri, uri=True, timeout=1) as queue_db:
                            queue_rows = queue_db.execute(
                                "SELECT state,COUNT(*) FROM bounty_queue_jobs GROUP BY state"
                            ).fetchall()
                            queue_counts = {str(state): int(count) for state, count in queue_rows}
                    except sqlite3.Error:
                        queue_counts = {"unavailable": 1}
                item["queue"] = queue_counts
                programs.append(item)
    except (sqlite3.Error, OSError, ValueError):
        return empty
    summary = {"programs": len(programs),
        "active": sum(1 for item in programs if item["state"] == "active"),
        "queued": sum(item["queue"].get("queued", 0) for item in programs),
        "running": sum(item["queue"].get("running", 0) for item in programs),
        "cross_program_match_groups": int(matches)}
    projection = [{"program_id": item["program_id"], "name": item["name"],
        "target": item["target"], "state": item["state"], "created_at": item["created_at"],
        "updated_at": item["updated_at"], "run_count": item["run_count"],
        "latest_run": item["latest_run"], "queue": item["queue"]} for item in programs]
    return {"available": True, "summary": summary, "programs": projection, "read_only": True}



def build_program_findings_dashboard_data(master_path: str | Path, programs_root: str | Path, program_id: str) -> dict:
    """Return one registered program's finding metadata without crossing program DB boundaries."""
    from uuid import UUID
    try:
        pid = str(UUID(program_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("A valid program UUID is required.") from exc
    catalog = Path(master_path).expanduser()
    if not catalog.is_file():
        raise ValueError("Unknown program ID.")
    try:
        with sqlite3.connect(catalog.resolve().as_uri() + "?mode=ro", uri=True, timeout=2) as master:
            row = master.execute("SELECT program_id,name,target,state FROM bounty_programs WHERE program_id=?", (pid,)).fetchone()
    except sqlite3.Error as exc:
        raise ValueError("Program catalog is unavailable.") from exc
    if row is None:
        raise ValueError("Unknown program ID.")
    program_db = Path(programs_root).expanduser() / pid / "agent.sqlite3"
    findings = []
    if program_db.is_file():
        try:
            with sqlite3.connect(program_db.resolve().as_uri() + "?mode=ro", uri=True, timeout=2) as db:
                db.row_factory = sqlite3.Row
                rows = db.execute("SELECT finding_id,title,target,severity,status,created_at,updated_at,evidence_count FROM findings ORDER BY created_at DESC,finding_id LIMIT 500").fetchall()
                findings = [dict(item) for item in rows]
        except (sqlite3.Error, OSError, ValueError) as exc:
            raise ValueError("Program findings database is unavailable or invalid.") from exc
    summary = {"total": len(findings), "critical": sum(1 for x in findings if x["severity"] == "critical"),
               "high": sum(1 for x in findings if x["severity"] == "high"),
               "confirmed": sum(1 for x in findings if x["status"] == "confirmed"),
               "new": sum(1 for x in findings if x["status"] == "new")}
    severity_counts = {key: sum(1 for item in findings if item["severity"] == key)
                       for key in ("critical", "high", "medium", "low", "info")}
    status_counts = {}
    for item in findings:
        status = str(item["status"])
        status_counts[status] = status_counts.get(status, 0) + 1
    return {"program": {"program_id": pid, "name": row[1], "target": row[2], "state": row[3]},
            "summary": summary, "analytics": {"severity_counts": severity_counts,
            "status_counts": status_counts}, "findings": findings, "read_only": True}


def build_findings_dashboard_data(database) -> list[dict]:
    """Return finding metadata only; evidence and descriptions stay out of the unauthenticated UI API."""
    return database.list_finding_summaries(limit=1000)



def build_finding_evidence_dashboard_data(database, finding_id: str) -> dict:
    """Return bounded, secret-redacted finding detail for authenticated operators only."""
    if not isinstance(finding_id, str) or not 1 <= len(finding_id) <= 64:
        raise ValueError("A valid finding ID is required.")
    finding = database.get_finding(finding_id)
    if finding is None:
        raise ValueError("Finding not found.")
    patterns = (
        (re.compile(r"(?i)(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
        (re.compile(r"(?i)(api[_-]?key|token|password|secret|authorization)\s*[:=]\s*[^\s,;]+"),
         r"\1=[REDACTED]"),
    )
    def clean(value, depth=0):
        if depth > 4:
            return "[nested value omitted]"
        if isinstance(value, str):
            for pattern, replacement in patterns:
                value = pattern.sub(replacement, value)
            return value[:2000]
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, list):
            return [clean(item, depth + 1) for item in value[:20]]
        if isinstance(value, dict):
            result = {}
            for key, item in list(value.items())[:20]:
                safe_key = str(key)[:80]
                if re.search(r"(?i)(api[_-]?key|token|password|secret|authorization)", safe_key):
                    result[safe_key] = "[REDACTED]"
                else:
                    result[safe_key] = clean(item, depth + 1)
            return result
        return str(value)[:500]
    return {
        "finding_id": finding["finding_id"], "title": clean(finding["title"]),
        "target": clean(finding["target"]), "severity": finding["severity"],
        "status": finding["status"], "description": clean(finding["description"]),
        "evidence": clean(finding.get("evidence", [])[:50]),
        "evidence_count": finding.get("evidence_count", 0),
        "updated_at": finding.get("updated_at"),
        "redaction_applied": True,
    }


def build_ecosystem_dashboard_data(database) -> dict:
    """Expose a bounded, read-only projection of human-reviewed discovery candidates."""
    candidates = database.list_discovery_candidates()[:200]
    changes = database.list_discovery_changes(limit=100)
    notifications = database.list_discovery_notifications(unread_only=True, limit=100)
    return {
        "summary": {
            "total": len(candidates),
            "pending": sum(1 for x in candidates if x["review_status"] == "pending"),
            "approved": sum(1 for x in candidates if x["review_status"] == "approved"),
            "rejected": sum(1 for x in candidates if x["review_status"] == "rejected"),
            "recent_changes": len(changes),
            "unread_notifications": len(notifications),
        },
        "candidates": [{
            "candidate_id": x["candidate_id"], "full_name": x["full_name"], "url": x["url"],
            "review_status": x["review_status"], "first_seen": x["first_seen"],
            "last_seen": x["last_seen"], "change_count": x["change_count"],
        } for x in candidates],
        "changes": [{
            "full_name": x["full_name"], "changed_at": x["changed_at"],
        } for x in changes],
        "notifications": [{
            "notification_id": x["notification_id"], "full_name": x["full_name"],
            "event_type": x["event_type"], "created_at": x["created_at"],
            "score": x["payload"].get("score") if isinstance(x.get("payload"), dict)
                     and isinstance(x["payload"].get("score"), int) else None,
            "risk_level": x["payload"].get("risk_level") if isinstance(x.get("payload"), dict)
                          and x["payload"].get("risk_level") in {"low", "medium", "high"} else "unknown",
        } for x in notifications],
        "read_only": True,
    }


def list_recon_namespaces(database, limit: int = 500) -> list[str]:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("Namespace listing limit must be between 1 and 1000.")
    with database.connect() as db:
        rows = db.execute("""SELECT namespace FROM asset_graph_assets
            UNION SELECT namespace FROM recon_schedules
            UNION SELECT namespace FROM recon_notifications
            ORDER BY namespace LIMIT ?""", (limit,)).fetchall()
    return [row["namespace"] for row in rows]


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>AI Hacking Agent</title><style>
:root{color-scheme:dark;--bg:#080d18;--panel:#111a2b;--panel2:#151f32;--line:#26354d;--text:#edf3ff;--muted:#91a2bc;--blue:#72a7ff;--cyan:#62d6d0;--green:#52d49b;--amber:#e8b86b;--red:#ff7e86;--shadow:0 18px 50px rgba(0,0,0,.22)}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:90px}body{font:14px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;max-width:1500px;margin:0 auto;padding:28px 30px 64px;background:radial-gradient(ellipse at 12% -12%,rgba(55,105,180,.22),transparent 38%),radial-gradient(ellipse at 95% 0%,rgba(30,125,126,.12),transparent 32%),var(--bg);color:var(--text)}
header{display:flex;justify-content:space-between;align-items:center;gap:18px;flex-wrap:wrap;padding:10px 2px 22px;border-bottom:1px solid var(--line)}
header h1{font-size:clamp(25px,3vw,36px);letter-spacing:-1.2px;margin:0;font-weight:760}header h1:before{content:"";display:inline-block;width:9px;height:30px;border-radius:8px;background:linear-gradient(180deg,var(--cyan),var(--blue));margin-right:13px;vertical-align:-5px;box-shadow:0 0 22px rgba(98,214,208,.35)}
header p{margin:7px 0 0}.muted{color:var(--muted)}.eyebrow{font-size:11px;text-transform:uppercase;letter-spacing:1.5px;color:var(--cyan);font-weight:750}
.primary-nav{position:sticky;top:0;z-index:10;display:flex;gap:7px;overflow-x:auto;padding:12px 0 14px;background:rgba(8,13,24,.9);backdrop-filter:blur(16px);border-bottom:1px solid rgba(38,53,77,.7)}
.primary-nav a{color:var(--muted);text-decoration:none;padding:8px 13px;border:1px solid transparent;border-radius:9px;white-space:nowrap;font-size:13px;font-weight:600;transition:.18s}
.primary-nav a:hover,.primary-nav a:focus{color:var(--text);background:#17243a;border-color:#344a69;outline:none}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin:18px 0}
.card{background:linear-gradient(145deg,rgba(21,31,50,.96),rgba(15,24,40,.96));border:1px solid var(--line);border-radius:16px;padding:19px;box-shadow:var(--shadow);min-width:0}
.metric{font-size:32px;font-weight:780;letter-spacing:-1px;font-variant-numeric:tabular-nums}
.metric-card{position:relative;overflow:hidden;min-height:120px}.metric-card:after{content:"";position:absolute;width:100px;height:100px;border-radius:50%;right:-35px;top:-45px;background:rgba(114,167,255,.09);filter:blur(2px)}.metric-label{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:1px;font-weight:700}.metric-value{font-size:32px;font-weight:780;letter-spacing:-1px;margin-top:8px;font-variant-numeric:tabular-nums}.metric-note{font-size:11px;color:var(--muted);margin-top:3px}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;margin:15px 0;align-items:center}
input,select,button{font:inherit;background:#0b1423;color:var(--text);border:1px solid #344660;border-radius:9px;padding:10px 12px;min-height:40px}input{min-width:220px}input:focus,select:focus,button:focus{outline:2px solid rgba(114,167,255,.55);outline-offset:2px}button{cursor:pointer;font-weight:700;background:linear-gradient(135deg,#2861a7,#3479b9);border-color:#4a8bd0;box-shadow:0 5px 18px rgba(38,97,167,.2);transition:transform .15s,filter .15s}button:hover{filter:brightness(1.12);transform:translateY(-1px)}button:disabled{opacity:.55;cursor:wait;transform:none}
section.card{margin-top:18px}h2{font-size:18px;letter-spacing:-.3px;margin:0 0 7px}h2:after{content:"";display:block;width:34px;height:2px;background:linear-gradient(90deg,var(--cyan),transparent);margin-top:10px}h3{font-size:14px;margin:8px 0 12px;color:#dbe8fb}.section{margin-top:20px}
table{width:100%;border-collapse:separate;border-spacing:0;display:table;overflow:hidden;border:1px solid var(--line);border-radius:12px;font-size:13px}
.analytics-bars{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:9px;margin:12px 0 16px}
.analytics-item{padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:#0c1727}
.analytics-label{display:flex;justify-content:space-between;gap:8px;font-size:12px;color:var(--muted);text-transform:capitalize}
.analytics-track{height:7px;margin-top:8px;background:#24344b;border-radius:8px;overflow:hidden}
.analytics-fill{height:100%;background:linear-gradient(90deg,var(--cyan),var(--blue));border-radius:8px}
.finding-detail{white-space:normal;max-width:280px;font-size:12px;color:var(--muted)}td,th{text-align:left;padding:12px 13px;border-bottom:1px solid rgba(38,53,77,.8);white-space:nowrap}th{color:#9db0ca;font-size:11px;text-transform:uppercase;letter-spacing:.8px;background:#101a2b;position:sticky;top:0}tbody tr:last-child td{border-bottom:0}tbody tr:hover{background:rgba(114,167,255,.055)}
pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:300px;overflow:auto;background:#0b1423;border:1px solid var(--line);padding:13px;border-radius:10px;color:#c5d4e9;font-size:12px}
.pill{display:inline-flex;align-items:center;border-radius:30px;background:#24354e;border:1px solid #354c6b;padding:3px 9px;font-size:11px;font-weight:700;color:#c5d9f4}.section-intro{color:var(--muted);max-width:900px;margin:0 0 13px;font-size:13px}
#bounty-programs,#engine-runs{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px}#bounty-programs>.card,#engine-runs>.card{margin:0;background:#101a2b;box-shadow:none;border-radius:13px}
#ecosystem-candidates,#ecosystem-changes,#ecosystem-notifications,#recon-assets,#recon-events,#recon-edges,#recon-providers,#recon-schedules,#recon-notifications{display:grid;gap:9px;align-content:start}
#ecosystem-candidates>.card,#ecosystem-changes>.card,#ecosystem-notifications>.card,#recon-assets>.card,#recon-events>.card,#recon-edges>.card,#recon-providers>.card,#recon-schedules>.card,#recon-notifications>.card{padding:12px 14px;background:#101a2b;box-shadow:none;border-radius:11px;font-size:12px}
#recon-graph svg{display:block;width:100%;max-width:100%;height:auto;min-height:280px;background:radial-gradient(ellipse at center,#17263c,#0b1423);border:1px solid #2b3d57;border-radius:13px}#recon-graph g{cursor:pointer}#recon-graph g:focus{outline:none}#recon-graph g:focus circle{stroke:#fff;stroke-width:3}
#recon-node-detail{padding:10px 12px;margin-top:10px;background:#0c1727;border:1px solid var(--line);border-radius:9px}
#agent-list{white-space:pre-line;line-height:1.9;font-size:13px}.status-good{color:var(--green)}.status-warn{color:var(--amber)}.status-bad{color:var(--red)}
#table{overflow-x:auto}.empty-state{padding:18px;color:var(--muted);border:1px dashed #354761;border-radius:10px;text-align:center}
@media(max-width:720px){body{padding:15px 13px 40px}.grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}.card{padding:14px;border-radius:13px}.metric-value,.metric{font-size:27px}input{min-width:0;flex:1;width:100%}.toolbar>*{flex:1}table{display:block;overflow-x:auto}td,th{padding:10px}.primary-nav{margin:0 -13px;padding-left:13px;padding-right:13px}header{align-items:flex-start}}
@media(max-width:420px){.grid{grid-template-columns:1fr 1fr}.metric-value{font-size:24px}.metric-card{min-height:105px}}
body.auth-required .primary-nav,body.auth-required #overview,body.auth-required #findings,body.auth-required #bounty,body.auth-required #engine,body.auth-required #operations,body.auth-required #ecosystem,body.auth-required #recon{display:none!important}
/* Tactical console skin */
:root{--bg:#050b0a;--panel:#0b1512;--panel2:#0e1d17;--line:#1d4734;--text:#e3fff0;--muted:#85a997;--blue:#63f5a5;--cyan:#41e8c1;--green:#5dff9b;--amber:#f3c969;--red:#ff6f79;--shadow:0 18px 50px rgba(0,0,0,.38)}
body{max-width:1600px;background-color:var(--bg);background-image:linear-gradient(rgba(49,255,143,.035) 1px,transparent 1px),linear-gradient(90deg,rgba(49,255,143,.035) 1px,transparent 1px),radial-gradient(ellipse at 12% -12%,rgba(29,255,137,.13),transparent 38%),radial-gradient(ellipse at 95% 0%,rgba(32,210,164,.08),transparent 32%);background-size:32px 32px,32px 32px,auto,auto}
header{border-bottom-color:#24533c}header h1{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:-1.5px;text-shadow:0 0 24px rgba(93,255,155,.2)}header h1:before{background:linear-gradient(180deg,var(--green),var(--cyan));box-shadow:0 0 24px rgba(93,255,155,.55)}
.card{background:linear-gradient(145deg,rgba(11,29,21,.97),rgba(7,18,14,.97));border-color:#1d4734;box-shadow:0 14px 42px rgba(0,0,0,.3),inset 0 1px rgba(93,255,155,.025)}
.primary-nav{background:rgba(5,11,10,.92);border-bottom-color:#1d4734}.primary-nav a:hover,.primary-nav a:focus{background:#10271b;border-color:#286344;color:#caffdd}
button{background:linear-gradient(135deg,#145c38,#14784a);border-color:#319a61;box-shadow:0 5px 18px rgba(20,120,74,.22)}button:hover{filter:brightness(1.18);box-shadow:0 0 18px rgba(93,255,155,.16)}
input,select,pre{background:#07110d;border-color:#24533c}h2:after{background:linear-gradient(90deg,var(--green),transparent)}.metric-card:after{background:rgba(93,255,155,.09)}
#recon-graph svg{background:radial-gradient(ellipse at center,#102b1e,#07110d);border-color:#24533c}.eyebrow{color:var(--green)}.pill{background:#10271b;border-color:#286344;color:#baffd2}
.console-layout{display:grid;grid-template-columns:minmax(0,1.45fr) minmax(230px,.8fr);gap:14px;margin:18px 0}
.console-panel{border:1px solid #24533c;border-radius:15px;background:rgba(3,12,8,.92);overflow:hidden;box-shadow:inset 0 0 35px rgba(31,255,130,.035),0 12px 36px rgba(0,0,0,.25)}
.console-head{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:11px 14px;border-bottom:1px solid #1d4734;background:#0b1b13;color:#9dffbf;font:700 11px ui-monospace,monospace;letter-spacing:1.2px}
.console-feed{height:220px;overflow:auto;padding:13px 15px;font:12px/1.75 ui-monospace,SFMono-Regular,Menlo,monospace;color:#a9d7b9}
.console-line{display:grid;grid-template-columns:76px 1fr;gap:10px;padding:2px 0;border-bottom:1px solid rgba(29,71,52,.35);overflow-wrap:anywhere}
.console-time{color:#56876a}.console-event{color:#a9f7c2}.console-event strong{color:#63f5a5;font-weight:700}.console-empty{color:#648774;padding:16px 0}
.command-stack{display:grid;gap:9px;align-content:start}.command-tile{padding:12px;border:1px solid #1d4734;border-radius:11px;background:#0b1711}
.command-tile strong{display:block;color:#baffd2;font:700 11px ui-monospace,monospace;letter-spacing:1px}.command-tile span{display:block;color:var(--muted);font-size:12px;margin-top:4px}
.system-led{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 11px var(--green);margin-right:7px;vertical-align:1px}
.live-tag{color:var(--green);font:700 10px ui-monospace,monospace;letter-spacing:1.2px}.toolbar .toggle-button{background:#0b1711;border-color:#286344;box-shadow:none}
.metric-value{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#baffd2}
@media(max-width:760px){.console-layout{grid-template-columns:1fr}.console-feed{height:180px}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
</style></head><body><header><div><div class="eyebrow"><span class="system-led"></span>AI-HACKING-AGENT // SECURITY OPERATIONS</div><h1>TACTICAL COMMAND CENTER</h1><p class="muted">Local security workspace <span id="mode-pill" class="pill">LOCAL · READ ONLY</span> <span id="last-updated" class="muted">Waiting for first sync…</span></p></div><div class="toolbar"><button id="auto-refresh" class="toggle-button" type="button" aria-pressed="true">● AUTO-SYNC ON</button><button id="auth-logout" type="button" hidden>Sign out</button><button id="refresh" aria-label="Refresh dashboard data">↻ &nbsp; Sync now</button></div></header><section id="auth-panel" class="card section" hidden><div class="eyebrow">Operator authentication</div><h2>Sign in to local dashboard</h2><p class="muted">Dashboard access is protected by the locally configured operator password.</p><form id="auth-form" class="toolbar"><input id="auth-password" type="password" autocomplete="current-password" minlength="12" maxlength="1024" placeholder="Dashboard password" required><button type="submit">Sign in</button></form><p id="auth-message" class="muted" role="status" aria-live="polite"></p></section><nav class="primary-nav" aria-label="Dashboard sections"><a href="#overview">Overview</a><a href="#findings">Findings</a><a href="#bounty">Bug Bounty</a><a href="#engine">Agent Runs</a><a href="#ecosystem">Ecosystem</a><a href="#recon">Recon Intelligence</a><a href="#operations">Operations</a><a href="#command-deck">Command Deck</a></nav><details id="shortcut-help" class="card" style="margin:12px 0"><summary>Operator shortcuts</summary><p class="muted">Press <kbd>/</kbd> to focus findings search, <kbd>R</kbd> to sync dashboard data, and <kbd>?</kbd> to toggle this help. Auto-sync runs every 30 seconds while this page is visible.</p></details><section id="command-deck" class="console-layout" aria-label="Live operations command deck"><div class="console-panel"><div class="console-head"><span>ROOT@AHA // EVENT STREAM</span><span class="live-tag"><span class="system-led"></span>LIVE TELEMETRY</span></div><div id="ops-feed" class="console-feed" role="log" aria-live="polite" aria-relevant="additions text"><div class="console-empty">[BOOT] Waiting for authenticated telemetry…</div></div></div><div class="command-stack"><div class="command-tile"><strong>01 / SYSTEM POSTURE</strong><span id="system-posture"><span class="system-led"></span>LOCAL DASHBOARD · SCOPE-GATED ENGINE</span></div><div class="command-tile"><strong>02 / QUICK NAVIGATION</strong><div class="toolbar"><button type="button" data-jump="#findings">Findings</button><button type="button" data-jump="#engine">Agent runs</button><button type="button" data-jump="#recon">Recon graph</button></div><span>Keyboard: / search · R sync · ? shortcuts</span></div><div class="command-tile"><strong>03 / SAFETY BOUNDARY</strong><span>Dashboard actions are limited to reviewed operator controls. No arbitrary shell, exploit, or scan command is exposed here.</span></div></div></section>
<div id="overview" class="grid"><section class="card metric-card"><div class="metric-label">Total findings</div><div class="metric" id="total">—</div></section><section class="card metric-card"><div class="metric-label">High / Critical</div><div class="metric" id="high">—</div></section><section class="card metric-card"><div class="metric-label">Confirmed</div><div class="metric" id="confirmed">—</div></section><section class="card metric-card"><div class="metric-label">Registered agents</div><div class="metric" id="agents">—</div></section><section class="card metric-card"><div class="metric-label">Audit chain</div><div class="metric" id="integrity">—</div><div class="muted" id="integrity-detail"></div></section></div>
<section id="findings" class="card"><div class="eyebrow">Vulnerability intelligence</div><h2>Findings</h2><div class="toolbar"><input id="search" placeholder="Search title or target"><select id="status"><option value="">All statuses</option><option>new</option><option>triaged</option><option>confirmed</option><option>false-positive</option><option>accepted</option><option>submitted</option><option>closed</option></select></div><div id="table" class="muted">Loading findings…</div></section>
<section id="bounty" class="card section"><div class="eyebrow">Program operations</div><h2>Bug Bounty Programs</h2><p class="muted">Read-only program lifecycle, run and durable queue overview. Authorization records, assignment payloads, finding evidence and job contents are not exposed.</p><div id="bounty-summary" class="grid"></div><div id="bounty-programs" class="muted">Loading programs…</div><div class="section"><h3>Program findings explorer</h3><p class="muted">Select a registered program to inspect its own finding metadata. Descriptions and evidence remain private and are not returned by this unauthenticated dashboard.</p><div class="toolbar"><select id="program-findings-select" aria-label="Select bounty program"><option value="">Select a program…</option></select><span id="program-findings-context" class="muted">Choose a program to load findings.</span></div><div id="program-findings-summary" class="grid"></div><h3>Severity distribution</h3><div id="program-findings-severity" class="analytics-bars" aria-label="Finding severity distribution"></div><div class="toolbar"><input id="program-findings-search" placeholder="Search finding title or target" aria-label="Search program findings"><select id="program-findings-severity-filter" aria-label="Filter by severity"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select><select id="program-findings-status-filter" aria-label="Filter by status"><option value="">All statuses</option><option>new</option><option>triaged</option><option>confirmed</option><option>false-positive</option><option>accepted</option><option>submitted</option><option>closed</option></select></div><div id="program-findings-table" class="muted">No program selected.</div></div></section>
<section id="engine" class="card section"><div class="eyebrow">Execution monitor</div><h2>Agent Engine Runs</h2><p class="muted">Read-only lifecycle monitor. Task payloads, results, authorization details, and event payloads are not exposed.</p><div id="engine-summary" class="grid"></div><div id="engine-runs" class="muted">Loading runs…</div></section><div id="operations" class="grid"><section class="card"><div class="eyebrow">System inventory</div><h2>Registered agents</h2><div id="agent-list" class="muted">Loading…</div></section><section class="card"><h2>Recent audit events</h2><pre id="audit">Loading…</pre></section></div>
<section id="ecosystem" class="card section"><div class="eyebrow">Continuous intelligence</div><h2>Open-Source Ecosystem Discovery</h2><p class="muted">Read-only review queue. Discovery candidates are metadata-only and require human review before approval or integration.</p><div id="ecosystem-summary" class="grid"></div><div class="grid"><section><h3>Candidate review queue</h3><div id="ecosystem-candidates" class="muted">Loading…</div></section><section><h3>Recent repository changes</h3><div id="ecosystem-changes" class="muted">—</div></section><section><h3>Discovery notifications</h3><div id="ecosystem-notifications" class="muted">—</div></section></div></section>
<section id="recon" class="card section"><div class="eyebrow">Attack surface visibility</div><h2>Recon Asset Intelligence</h2><p class="muted">Read-only view. Enter the authorization ID or isolated program UUID used as the asset-history namespace.</p><div class="toolbar"><input id="namespace" maxlength="200" list="namespace-options" placeholder="Authorization ID / Program UUID"><datalist id="namespace-options"></datalist><button id="load-recon">Load recon data</button></div><div id="recon-summary" class="grid"></div><div class="card section"><h3>Interactive relationship graph</h3><p class="muted">Bounded SVG view. Select a node to inspect its scope and observation metadata.</p><div id="recon-graph" role="region" aria-label="Asset relationship graph" class="muted">Load a namespace to visualize relationships.</div><div id="recon-node-detail" class="muted" aria-live="polite"></div></div><div class="grid"><section><h3>Asset graph</h3><div id="recon-assets" class="muted">Enter a namespace to load.</div></section><section><h3>Change timeline</h3><div id="recon-events" class="muted">—</div></section><section><h3>Asset relationships</h3><div id="recon-edges" class="muted">—</div></section></div><div class="grid"><section><h3>Provider health</h3><div id="recon-providers" class="muted">—</div></section><section><h3>Schedules</h3><div id="recon-schedules" class="muted">—</div></section><section><h3>Notifications</h3><div id="recon-notifications" class="muted">—</div></section></div></section>
<script>
let findings=[],agents=[],programFindings=[],dashboardCsrf=null,dashboardRole='viewer';
let autoRefreshEnabled=true,refreshTimer=null,refreshBusy=false,engineRuns=[],latestAudit=[];
async function startDashboard(){
 const response=await fetch('/api/auth/status');const auth=await response.json();
 if(auth.enabled&&!auth.authenticated){document.body.classList.add('auth-required');el('auth-panel').hidden=false;el('auth-logout').hidden=true;el('auth-message').textContent='Authentication is required.';return}
 document.body.classList.remove('auth-required');el('auth-panel').hidden=true;el('auth-logout').hidden=!auth.enabled;dashboardCsrf=auth.csrf_token||null;dashboardRole=auth.role||'viewer';el('mode-pill').textContent=dashboardRole==='operator'?'LOCAL · OPERATOR':'LOCAL · READ ONLY';
 await refreshDashboard(false);
 configureAutoRefresh();
}
async function refreshDashboard(silent=true){
 if(refreshBusy)return;
 refreshBusy=true;
 try{await Promise.all([load(),loadEngine(),loadBugBounty(),loadEcosystem(),loadNamespaces()]);
  const reconNamespace=el('namespace').value.trim();if(reconNamespace)await loadRecon();setUpdated();
 }catch(error){if(!silent)throw error;const feed=el('ops-feed');if(feed)feed.dataset.error='1';}
 finally{refreshBusy=false}
}
function configureAutoRefresh(){
 if(refreshTimer)clearInterval(refreshTimer);
 refreshTimer=setInterval(()=>{if(autoRefreshEnabled&&document.visibilityState==='visible')refreshDashboard(true)},30000);
 const button=el('auto-refresh');button.setAttribute('aria-pressed',String(autoRefreshEnabled));button.textContent=autoRefreshEnabled?'● AUTO-SYNC ON':'○ AUTO-SYNC OFF';
}
function renderOpsFeed(){
 const root=el('ops-feed');if(!root)return;root.replaceChildren();const entries=[];
 (latestAudit||[]).forEach(item=>entries.push({time:item.created_at,type:item.event_type,message:item.message||''}));
 (engineRuns||[]).forEach(run=>(run.events||[]).forEach(item=>entries.push({time:item.created_at,type:'agent.'+item.event_type,message:'Run '+run.run_id+' · '+run.status})));
 entries.sort((a,b)=>String(b.time||'').localeCompare(String(a.time||'')));
 if(!entries.length){const empty=document.createElement('div');empty.className='console-empty';empty.textContent='[IDLE] No activity recorded yet. Engine telemetry will appear here.';root.append(empty);return}
 entries.slice(0,16).forEach(item=>{const line=document.createElement('div');line.className='console-line';const time=document.createElement('span');time.className='console-time';time.textContent=item.time?new Date(item.time).toLocaleTimeString():'--:--:--';const message=document.createElement('span');message.className='console-event';const strong=document.createElement('strong');strong.textContent='['+String(item.type||'EVENT').toUpperCase()+'] ';message.append(strong,document.createTextNode(String(item.message||'Lifecycle event').slice(0,220)));line.append(time,message);root.append(line)});
}
const el=id=>document.getElementById(id);
function cell(value){const td=document.createElement('td');td.textContent=String(value??'');return td}
function renderMetrics(id,values){const root=el(id);root.replaceChildren();Object.entries(values||{}).forEach(([label,value])=>{const card=document.createElement('div');card.className='card metric-card';const name=document.createElement('div');name.className='metric-label';name.textContent=label.replaceAll('_',' ');const number=document.createElement('div');number.className='metric-value';number.textContent=String(value??'—');card.append(name,number);root.append(card)})}
function setUpdated(){const node=el('last-updated');if(node)node.textContent='· Last sync '+new Date().toLocaleTimeString()}

function render(){const q=el('search').value.toLowerCase(),s=el('status').value;const rows=findings.filter(x=>(!s||x.status===s)&&(!q||String(x.title+' '+x.target).toLowerCase().includes(q)));const table=document.createElement('table');const head=document.createElement('tr');['Title','Target','Severity','Status','Evidence items','Updated',...(dashboardRole==='operator'?['Operator action']:[])].forEach(x=>{const th=document.createElement('th');th.textContent=x;head.append(th)});const thead=document.createElement('thead');thead.append(head);table.append(thead);const body=document.createElement('tbody');rows.forEach(x=>{const tr=document.createElement('tr');[x.title,x.target,x.severity,x.status,x.evidence_count,x.updated_at||x.created_at].forEach(v=>tr.append(cell(v)));
if(dashboardRole==='operator'){
 const td=document.createElement('td'),select=document.createElement('select');
 ['new','triaged','confirmed','false-positive','accepted','submitted','closed'].forEach(status=>{const option=document.createElement('option');option.value=status;option.textContent=status;option.selected=status===x.status;select.append(option)});
 const button=document.createElement('button');button.type='button';button.textContent='Update';button.addEventListener('click',async()=>{
  button.disabled=true;try{const response=await fetch('/api/findings/status',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':dashboardCsrf||''},body:JSON.stringify({finding_id:x.finding_id,status:select.value,reason:'Updated via local dashboard'})});
   const result=await response.json();if(!response.ok)throw new Error(result.error||'Update rejected');await load();
  }catch(error){button.title=String(error);button.textContent='Retry'}finally{button.disabled=false}
 });const evidenceButton=document.createElement('button');evidenceButton.type='button';evidenceButton.textContent='Review evidence';
 evidenceButton.addEventListener('click',async()=>{
  evidenceButton.disabled=true;try{
   const response=await fetch('/api/findings/detail?finding_id='+encodeURIComponent(x.finding_id));
   const result=await response.json();if(!response.ok)throw new Error(result.error||'Evidence review unavailable');
   const panel=document.createElement('details');panel.open=true;const summary=document.createElement('summary');summary.textContent='Evidence review · '+result.evidence_count+' item(s) · secrets redacted';panel.append(summary);
   const description=document.createElement('p');description.textContent=result.description;panel.append(description);
   const evidence=document.createElement('pre');evidence.textContent=JSON.stringify(result.evidence,null,2);panel.append(evidence);td.append(panel);
  }catch(error){evidenceButton.title=String(error)}finally{evidenceButton.disabled=false}
 });td.append(select,button,evidenceButton);tr.append(td);
}
body.append(tr)});table.append(body);el('table').replaceChildren(table);if(!rows.length)el('table').textContent='No findings match this filter.'}
async function load(){const [f,a,u,v]=await Promise.all([fetch('/api/findings'),fetch('/api/agents'),fetch('/api/audit'),fetch('/api/audit/verify')]);for(const response of [f,a,u,v])if(!response.ok)throw new Error('Dashboard API unavailable ('+response.status+')');findings=await f.json();agents=await a.json();latestAudit=await u.json();const integrity=await v.json();el('total').textContent=findings.length;el('high').textContent=findings.filter(x=>['high','critical'].includes(x.severity)).length;el('confirmed').textContent=findings.filter(x=>x.status==='confirmed').length;el('agents').textContent=agents.length;el('integrity').textContent=integrity.valid?'VALID':'INVALID';el('integrity-detail').textContent=integrity.checked+' events checked';el('agent-list').textContent=agents.map(x=>x.name+' — '+x.description).join('\\n');el('audit').textContent=JSON.stringify(latestAudit,null,2);render();renderOpsFeed();setUpdated()}
function renderItems(id,items,fields){const root=el(id);root.replaceChildren();if(!items.length){root.textContent='No records.';return}items.slice(0,100).forEach(item=>{const card=document.createElement('div');card.className='card';fields.forEach(([label,key])=>{const line=document.createElement('div');line.textContent=label+': '+String(item[key]??'—');card.append(line)});root.append(card)})}
function renderSeverityAnalytics(counts){
 const root=el('program-findings-severity');root.replaceChildren();
 const entries=Object.entries(counts||{}),max=Math.max(1,...entries.map(([,count])=>Number(count)||0));
 entries.forEach(([label,count])=>{const item=document.createElement('div');item.className='analytics-item';const line=document.createElement('div');line.className='analytics-label';const name=document.createElement('span');name.textContent=label;const value=document.createElement('strong');value.textContent=String(count);line.append(name,value);const track=document.createElement('div');track.className='analytics-track';const fill=document.createElement('div');fill.className='analytics-fill';fill.style.width=(Math.max(0,Number(count)||0)/max*100)+'%';track.append(fill);item.append(line,track);root.append(item)});
}
function renderProgramFindings(data){
 programFindings=Array.isArray(data.findings)?data.findings:[];
 renderMetrics('program-findings-summary',data.summary);
 renderSeverityAnalytics(data.analytics&&data.analytics.severity_counts);
 renderProgramFindingsTable();
}
function renderProgramFindingsTable(){
 const root=el('program-findings-table');root.replaceChildren();
 const query=el('program-findings-search').value.trim().toLowerCase();
 const severity=el('program-findings-severity-filter').value,status=el('program-findings-status-filter').value;
 const rows=programFindings.filter(item=>(!severity||item.severity===severity)&&(!status||item.status===status)&&(!query||String(item.title+' '+item.target).toLowerCase().includes(query)));
 if(!rows.length){root.textContent=programFindings.length?'No findings match the selected filters.':'No findings recorded for this program yet.';return}
 const table=document.createElement('table'),head=document.createElement('tr');
 ['Finding','Target','Severity','Status','Evidence items','Updated','Metadata'].forEach(label=>{const th=document.createElement('th');th.textContent=label;head.append(th)});
 const thead=document.createElement('thead');thead.append(head);table.append(thead);const body=document.createElement('tbody');
 rows.forEach(item=>{
  const tr=document.createElement('tr');
  [item.title,item.target,item.severity,item.status,item.evidence_count,item.updated_at||item.created_at].forEach(value=>tr.append(cell(value)));
  const detailCell=document.createElement('td'),details=document.createElement('details'),summary=document.createElement('summary');summary.textContent='View metadata';details.append(summary);
  const detail=document.createElement('div');detail.className='finding-detail';
  [['Finding ID',item.finding_id],['Created',item.created_at],['Last updated',item.updated_at],['Evidence items',item.evidence_count]].forEach(([label,value])=>{const line=document.createElement('div');line.textContent=label+': '+String(value??'—');detail.append(line)});
  details.append(detail);detailCell.append(details);tr.append(detailCell);body.append(tr);
 });
 table.append(body);root.append(table);
}
async function loadProgramFindings(programId){
 const context=el('program-findings-context'),root=el('program-findings-table');
 if(!programId){programFindings=[];context.textContent='Choose a program to load findings.';root.textContent='No program selected.';el('program-findings-summary').replaceChildren();el('program-findings-severity').replaceChildren();return}
 context.textContent='Loading program findings…';root.textContent='Loading…';
 const response=await fetch('/api/bug-bounty/findings?program_id='+encodeURIComponent(programId));
 if(!response.ok){context.textContent='Could not load program findings ('+response.status+').';root.textContent='No finding data available.';return}
 const data=await response.json();context.textContent=data.program.name+' · '+data.program.target+' · '+data.program.state;renderProgramFindings(data);
}
async function loadBugBounty(){
 const response=await fetch('/api/bug-bounty');if(!response.ok)throw new Error('Bug bounty endpoint returned '+response.status);
 const data=await response.json();renderMetrics('bounty-summary',data.available?data.summary:{programs:'—',active:'—',queued:'—',running:'—'});
 const root=el('bounty-programs');root.replaceChildren();
 if(!data.programs.length){root.textContent='No registered bounty programs.';return}
 data.programs.forEach(program=>{
  const card=document.createElement('div');card.className='card';
  const heading=document.createElement('div');heading.textContent=program.name+' — '+program.state;card.append(heading);
  const target=document.createElement('div');target.className='muted';target.textContent='Target: '+program.target+' · Program: '+program.program_id;card.append(target);
  const stats=document.createElement('div');stats.textContent='Runs: '+program.run_count+' · Latest: '+(program.latest_run?program.latest_run.status:'none')+' · Queue: '+JSON.stringify(program.queue);card.append(stats);
  const updated=document.createElement('div');updated.className='muted';updated.textContent='Updated '+program.updated_at;card.append(updated);
  const select=el('program-findings-select');
  const option=document.createElement('option');option.value=program.program_id;option.textContent=program.name+' · '+program.state;select.append(option);
  const inspect=document.createElement('button');inspect.type='button';inspect.textContent='View findings';inspect.addEventListener('click',()=>{select.value=program.program_id;loadProgramFindings(program.program_id).catch(()=>{})});card.append(inspect);
  root.append(card);
 });
 const select=el('program-findings-select');if(!select.dataset.bound){select.addEventListener('change',()=>loadProgramFindings(select.value).catch(()=>{}));select.dataset.bound='1'}
}
async function loadEngine(){
 const response=await fetch('/api/engine/runs');if(!response.ok)throw new Error('Engine endpoint returned '+response.status);
 const data=await response.json();engineRuns=Array.isArray(data.runs)?data.runs:[];renderOpsFeed();renderMetrics('engine-summary',data.available?data.summary:{runs:'—',running:'—',completed:'—'});
 const root=el('engine-runs');root.replaceChildren();
 if(!data.runs.length){root.textContent='No agent runs recorded.';return}
 data.runs.forEach(run=>{
  const card=document.createElement('div');card.className='card';
  const title=document.createElement('div');title.textContent='Run '+run.run_id+' — '+run.status;card.append(title);
  const meta=document.createElement('div');meta.className='muted';meta.textContent='Created '+run.created_at+' · Updated '+run.updated_at;card.append(meta);
  run.steps.forEach(step=>{const line=document.createElement('div');line.textContent=step.agent+' / '+step.assignment_id+' — '+step.status+(step.error_type?' ('+step.error_type+')':'');card.append(line)});
  const timeline=document.createElement('details');const summary=document.createElement('summary');summary.textContent='Lifecycle events ('+run.events.length+')';timeline.append(summary);run.events.forEach(event=>{const line=document.createElement('div');line.textContent=event.created_at+' — '+event.event_type;timeline.append(line)});card.append(timeline);
  root.append(card);
 });
}
async function operatorPost(path,payload){
 const response=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':dashboardCsrf||''},body:JSON.stringify(payload)});
 const result=await response.json();if(!response.ok)throw new Error(result.error||'Operator action rejected');return result;
}
function renderEcosystemCandidates(items){
 const root=el('ecosystem-candidates');root.replaceChildren();if(!items.length){root.textContent='No candidates in the review queue.';return}
 items.slice(0,100).forEach(item=>{
  const card=document.createElement('div');card.className='card';
  const title=document.createElement('strong');title.textContent=item.full_name;card.append(title);
  const meta=document.createElement('div');meta.className='muted';meta.textContent='Review: '+item.review_status+' · Changes: '+item.change_count+' · Last seen: '+item.last_seen;card.append(meta);
  if(dashboardRole==='operator'){
   const actions=document.createElement('div');actions.className='toolbar';
   ['reviewed','approved','rejected'].forEach(decision=>{const button=document.createElement('button');button.type='button';button.textContent=decision;button.addEventListener('click',async()=>{
    button.disabled=true;try{await operatorPost('/api/ecosystem/review',{candidate_id:item.candidate_id||item.full_name,decision});await loadEcosystem()}catch(error){button.title=String(error)}finally{button.disabled=false}
   });actions.append(button)});card.append(actions);
  }
  root.append(card);
 });
}
async function renderReconSchedules(items,namespace){
 const root=el('recon-schedules');root.replaceChildren();if(!items.length){root.textContent='No schedules configured.';return}
 items.slice(0,100).forEach(item=>{
  const card=document.createElement('div');card.className='card';
  const title=document.createElement('strong');title.textContent=item.target;card.append(title);
  const meta=document.createElement('div');meta.className='muted';meta.textContent='Enabled: '+item.enabled+' · Every '+item.interval_seconds+'s · Last: '+(item.last_status||'—')+' · Next: '+(item.next_run_at||'—');card.append(meta);
  if(dashboardRole==='operator'){
   const button=document.createElement('button');button.type='button';button.textContent=item.enabled?'Pause schedule':'Enable schedule';
   button.addEventListener('click',async()=>{button.disabled=true;try{await operatorPost('/api/recon/schedule',{schedule_id:item.schedule_id,namespace,enabled:!item.enabled});await loadRecon()}catch(error){button.title=String(error)}finally{button.disabled=false}});card.append(button);
  }
  root.append(card);
 });
}
async function renderReconNotifications(items,namespace){
 const root=el('recon-notifications');root.replaceChildren();if(!items.length){root.textContent='No notifications.';return}
 items.slice(0,200).forEach(item=>{
  const card=document.createElement('div');card.className='card';
  const title=document.createElement('strong');title.textContent=item.event_type+' · '+item.asset;card.append(title);
  const meta=document.createElement('div');meta.className='muted';meta.textContent='Created: '+item.created_at+' · Delivered: '+item.delivered;card.append(meta);
  if(dashboardRole==='operator'&&!item.delivered){
   const button=document.createElement('button');button.type='button';button.textContent='Acknowledge';
   button.addEventListener('click',async()=>{button.disabled=true;try{await operatorPost('/api/recon/notifications/deliver',{notification_ids:[item.notification_id],namespace});await loadRecon()}catch(error){button.title=String(error)}finally{button.disabled=false}});card.append(button);
  }
  root.append(card);
 });
}
function renderEcosystemNotifications(items){
  const root=el('ecosystem-notifications');root.replaceChildren();
  if(!items.length){root.textContent='No unread discovery notifications.';return}
  items.slice(0,100).forEach(item=>{
   const card=document.createElement('div');card.className='card';
   const title=document.createElement('strong');title.textContent=item.full_name;card.append(title);
   const meta=document.createElement('div');meta.className='muted';meta.textContent=item.event_type+' · Score '+(item.score??'—')+' · Risk '+item.risk_level+' · '+item.created_at;card.append(meta);
   if(dashboardRole==='operator'){
    const button=document.createElement('button');button.type='button';button.textContent='Acknowledge';
    button.addEventListener('click',async()=>{button.disabled=true;try{await operatorPost('/api/ecosystem/notifications/acknowledge',{notification_id:item.notification_id});await loadEcosystem()}catch(error){button.title=String(error)}finally{button.disabled=false}});
    card.append(button);
   }
   root.append(card);
  });
}
async function loadEcosystem(){const response=await fetch('/api/ecosystem');if(!response.ok)throw new Error('Ecosystem endpoint returned '+response.status);const data=await response.json();renderMetrics('ecosystem-summary',data.summary);renderEcosystemCandidates(data.candidates);renderItems('ecosystem-changes',data.changes,[['Repository','full_name'],['Changed','changed_at']]);renderEcosystemNotifications(data.notifications||[])}
async function loadNamespaces(){const response=await fetch('/api/recon/namespaces');if(!response.ok)throw new Error('Namespace list unavailable');const values=await response.json();const list=el('namespace-options');list.replaceChildren();values.forEach(value=>{const option=document.createElement('option');option.value=value;list.append(option)})}
function renderReconGraph(data){
 const root=el('recon-graph'),detail=el('recon-node-detail');root.replaceChildren();detail.textContent='';
 const ns='http://www.w3.org/2000/svg',width=960,height=560,assets=Array.isArray(data.assets)?data.assets.slice(0,60):[];
 const byName=new Map(assets.map(a=>[a.asset,a])),edges=(Array.isArray(data.edges)?data.edges:[]).filter(e=>byName.has(e.source)&&byName.has(e.target)).slice(0,100);
 if(!assets.length){root.textContent='No assets are available for this namespace.';return}
 const svg=document.createElementNS(ns,'svg');svg.setAttribute('viewBox','0 0 '+width+' '+height);svg.setAttribute('width','100%');svg.setAttribute('role','img');svg.setAttribute('aria-label','Asset relationship graph with '+assets.length+' assets and '+edges.length+' relationships');
 const pos=new Map(),cx=width/2,cy=height/2,rx=width*.39,ry=height*.38;
 assets.forEach((a,i)=>{const angle=(Math.PI*2*i/assets.length)-Math.PI/2;pos.set(a.asset,{x:cx+Math.cos(angle)*rx,y:cy+Math.sin(angle)*ry})});
 edges.forEach(e=>{const a=pos.get(e.source),b=pos.get(e.target);if(!a||!b)return;const line=document.createElementNS(ns,'line');line.setAttribute('x1',a.x);line.setAttribute('y1',a.y);line.setAttribute('x2',b.x);line.setAttribute('y2',b.y);line.setAttribute('stroke','#718096');line.setAttribute('stroke-width','2');svg.append(line)});
 const colors={in_scope:'#2f9e72',out_of_scope:'#d45b5b',unverified:'#d6a34a'};
 assets.forEach(a=>{const p=pos.get(a.asset),g=document.createElementNS(ns,'g');g.setAttribute('tabindex','0');g.setAttribute('role','button');g.setAttribute('aria-label',a.asset+', '+a.scope_status);
 const circle=document.createElementNS(ns,'circle');circle.setAttribute('cx',p.x);circle.setAttribute('cy',p.y);circle.setAttribute('r','9');circle.setAttribute('fill',colors[a.scope_status]||'#718096');circle.setAttribute('stroke','#e7edf5');circle.setAttribute('stroke-width','1.5');g.append(circle);
 const label=document.createElementNS(ns,'text');label.setAttribute('x',p.x+13);label.setAttribute('y',p.y+4);label.setAttribute('fill','#e7edf5');label.setAttribute('font-size','12');label.textContent=a.asset.length>25?a.asset.slice(0,22)+'…':a.asset;g.append(label);
 const title=document.createElementNS(ns,'title');title.textContent=a.asset+' · '+a.scope_status;g.append(title);
 const inspect=()=>{detail.textContent='Asset: '+a.asset+' | Type: '+a.type+' | Role: '+a.role+' | Scope: '+a.scope_status+' | Authorized: '+a.authorized+' | Confidence: '+a.confidence+' | Last observed: '+a.last_observed};
 g.addEventListener('click',inspect);g.addEventListener('keydown',event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();inspect()}});svg.append(g)});
 root.append(svg);const legend=document.createElement('p');legend.className='muted';legend.textContent='In scope · Out of scope · Unverified. Showing up to 60 assets and 100 stored edges.';root.append(legend);
}
async function loadRecon(){const ns=el('namespace').value.trim();if(!ns){el('recon-summary').textContent='Namespace is required.';return}const response=await fetch('/api/recon?namespace='+encodeURIComponent(ns));if(!response.ok)throw new Error('Recon endpoint returned '+response.status);const data=await response.json();renderMetrics('recon-summary',data.summary);renderItems('recon-assets',data.assets,[['Asset','asset'],['Type','type'],['Role','role'],['Scope','scope_status'],['Authorized','authorized'],['Last observed','last_observed']]);renderItems('recon-events',data.events,[['Event','event_type'],['Asset','asset'],['Changed','changed_at'],['Scope','scope_status']]);renderItems('recon-edges',data.edges,[['Source','source'],['Relationship','relation'],['Target','target'],['Endpoint scopes','source_scope']]);renderItems('recon-providers',data.providers,[['Provider','provider'],['Health','health'],['Last status','last_status'],['Failures','consecutive_failures'],['Next allowed','next_allowed_at']]);renderReconSchedules(data.schedules,ns);renderReconNotifications(data.notifications,ns)}
el('refresh').addEventListener('click',()=>{const b=el('refresh');b.disabled=true;b.textContent='Syncing…';refreshDashboard(false).catch(e=>{el('table').textContent='Refresh failed: '+e}).finally(()=>{b.disabled=false;b.textContent='↻  Sync now'})});
 el('auto-refresh').addEventListener('click',()=>{autoRefreshEnabled=!autoRefreshEnabled;configureAutoRefresh()});
 document.querySelectorAll('[data-jump]').forEach(button=>button.addEventListener('click',()=>document.querySelector(button.dataset.jump)?.scrollIntoView({behavior:'smooth',block:'start'})));
 document.addEventListener('keydown',event=>{const tag=(event.target&&event.target.tagName||'').toLowerCase();if(['input','textarea','select'].includes(tag)||event.ctrlKey||event.metaKey||event.altKey)return;if(event.key==='/'){event.preventDefault();el('search').focus()}else if(event.key.toLowerCase()==='r'){event.preventDefault();refreshDashboard(true)}else if(event.key==='?'){const node=el('shortcut-help');if(node)node.open=!node.open}});
 document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible'&&autoRefreshEnabled)refreshDashboard(true)});
el('auth-form').addEventListener('submit',async event=>{event.preventDefault();const button=el('auth-form').querySelector('button');button.disabled=true;el('auth-message').textContent='Signing in…';try{const response=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:el('auth-password').value})});const result=await response.json();if(!response.ok)throw new Error(result.error||'Sign in failed');el('auth-password').value='';await startDashboard()}catch(error){el('auth-message').textContent='Sign in failed. Check the password or wait before retrying.'}finally{button.disabled=false}});
el('auth-logout').addEventListener('click',async()=>{try{const response=await fetch('/api/auth/logout',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':dashboardCsrf||''},body:'{}'});if(response.ok){dashboardCsrf=null;await startDashboard()}}catch(error){el('auth-message').textContent='Sign out failed.'}});el('search').addEventListener('input',render);el('status').addEventListener('change',render);el('program-findings-search').addEventListener('input',renderProgramFindingsTable);el('program-findings-severity-filter').addEventListener('change',renderProgramFindingsTable);el('program-findings-status-filter').addEventListener('change',renderProgramFindingsTable);el('load-recon').addEventListener('click',()=>loadRecon().catch(e=>el('recon-summary').textContent='Recon error: '+e));startDashboard().catch(e=>el('table').textContent='Dashboard error: '+e);
</script></body></html>"""

def create_dashboard_server(host: str = "127.0.0.1", port: int = 0):
    """Build a loopback-only read-only server; port=0 supports embedded/test use."""
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Dashboard may only bind to loopback.")
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        raise ValueError("Port must be between 0 and 65535.")
    from ai_hacking_agent.dashboard_auth import DashboardAuthManager
    auth_manager = DashboardAuthManager(
        password=os.environ.get("AHA_DASHBOARD_PASSWORD"),
        role=os.environ.get("AHA_DASHBOARD_ROLE", "viewer"),
    )
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, status, payload, headers=None):
            body = json.dumps(payload, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _session(self):
            return auth_manager.authenticate(self.headers.get("Cookie", ""))

        def _operator_session(self):
            session = self._session()
            if not auth_manager.enabled or not DashboardAuthManager.allows_role(session, "operator"):
                self._send_json(403, {"error": "operator_role_required"})
                return None
            supplied = self.headers.get("X-CSRF-Token", "")
            if not supplied or not hmac.compare_digest(session["csrf_token"], supplied):
                self._send_json(403, {"error": "csrf_validation_failed"})
                return None
            return session

        def _audit_auth_event(self, event_type):
            from datetime import datetime, timezone
            controller = MasterController(database_path())
            controller.database.add_audit_event(
                event_type, "Local dashboard session event.", datetime.now(timezone.utc).isoformat())

        def _request_origin_allowed(self, require_origin=False):
            from urllib.parse import urlsplit
            host = self.headers.get("Host", "").strip().lower()
            port = self.server.server_address[1]
            allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
            if host not in allowed_hosts:
                self.send_error(400, "Invalid Host header")
                return False
            origin = self.headers.get("Origin")
            if require_origin and not origin:
                self.send_error(403, "Origin header is required")
                return False
            if origin:
                parsed = urlsplit(origin)
                if parsed.scheme != "http" or parsed.netloc.lower() != host or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
                    self.send_error(403, "Cross-origin dashboard requests are not allowed")
                    return False
            return True

        def do_GET(self):
            if not self._request_origin_allowed():
                return
            from urllib.parse import parse_qs, urlsplit
            request = urlsplit(self.path)
            if request.path == "/":
                body, kind = PAGE.encode(), "text/html; charset=utf-8"
            elif request.path == "/api/auth/status":
                session = self._session()
                self._send_json(200, {"enabled": auth_manager.enabled,
                    "authenticated": bool(session) if auth_manager.enabled else True,
                    "role": session["role"] if session else None,
                    "csrf_token": session["csrf_token"] if session else None})
                return
            elif request.path.startswith("/api/") and auth_manager.enabled and not self._session():
                self._send_json(401, {"error": "authentication_required"})
                return
            else:
                controller = MasterController(database_path())
            if request.path == "/api/auth/status" or request.path == "/":
                pass
            elif request.path == "/api/bug-bounty":
                root = Path(database_path()).expanduser().parent / "bug-bounty"
                body, kind = json.dumps(build_bug_bounty_dashboard_data(
                    root / "master.sqlite3", root / "programs")).encode(), "application/json"
            elif request.path == "/api/bug-bounty/findings":
                root = Path(database_path()).expanduser().parent / "bug-bounty"
                params = parse_qs(request.query, keep_blank_values=True)
                program_ids = params.get("program_id", [])
                if len(program_ids) != 1:
                    self.send_error(400, "Exactly one program_id is required"); return
                try:
                    payload = build_program_findings_dashboard_data(root / "master.sqlite3", root / "programs", program_ids[0])
                except ValueError as exc:
                    self.send_error(404 if "Unknown program" in str(exc) else 400, str(exc)); return
                body, kind = json.dumps(payload, ensure_ascii=False).encode(), "application/json"
            elif request.path == "/api/engine/runs":
                body, kind = json.dumps(build_engine_dashboard_data()).encode(), "application/json"
            elif request.path == "/api/ecosystem":
                body, kind = json.dumps(build_ecosystem_dashboard_data(controller.database)).encode(), "application/json"
            elif request.path == "/api/recon/namespaces":
                body, kind = json.dumps(list_recon_namespaces(controller.database)).encode(), "application/json"
            elif request.path == "/api/recon":
                params = parse_qs(request.query, keep_blank_values=True)
                namespaces = params.get("namespace", [])
                if len(namespaces) != 1:
                    self.send_error(400, "Exactly one namespace is required"); return
                try:
                    payload = build_recon_dashboard_data(controller.database, namespaces[0])
                except ValueError as exc:
                    self.send_error(400, str(exc)); return
                body, kind = json.dumps(payload, ensure_ascii=False).encode(), "application/json"
            elif request.path == "/api/findings/detail":
                session = self._session()
                if not auth_manager.enabled or not DashboardAuthManager.allows_role(session, "operator"):
                    self._send_json(403, {"error": "operator_role_required"}); return
                params = parse_qs(request.query, keep_blank_values=True)
                finding_ids = params.get("finding_id", [])
                if len(finding_ids) != 1:
                    self._send_json(400, {"error": "exactly_one_finding_id_required"}); return
                try:
                    payload = build_finding_evidence_dashboard_data(controller.database, finding_ids[0])
                except ValueError as exc:
                    self._send_json(404, {"error": "finding_not_found"}); return
                self._send_json(200, payload); return
            elif request.path == "/api/findings":
                body, kind = json.dumps(build_findings_dashboard_data(controller.database)).encode(), "application/json"
            elif request.path == "/api/audit":
                body, kind = json.dumps(controller.database.list_audit_events(50)).encode(), "application/json"
            elif request.path == "/api/audit/verify":
                body, kind = json.dumps(controller.database.verify_audit_chain()).encode(), "application/json"
            elif request.path == "/api/agents":
                body, kind = json.dumps(Orchestrator(controller).list_agents()).encode(), "application/json"
            else:
                self.send_error(404); return
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(body)
        def do_POST(self):
            if not self._request_origin_allowed(require_origin=True):
                return
            if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
                self._send_json(415, {"error": "application_json_required"}); return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"}); return
            if length < 1 or length > 8192:
                self._send_json(413 if length > 8192 else 400, {"error": "invalid_request_size"}); return
            try:
                payload = json.loads(self.rfile.read(length))
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._send_json(400, {"error": "invalid_json"}); return
            if not isinstance(payload, dict):
                self._send_json(400, {"error": "json_object_required"}); return
            if self.path == "/api/auth/login":
                if not auth_manager.enabled:
                    self._send_json(409, {"error": "authentication_not_configured"}); return
                result = auth_manager.login(self.client_address[0], payload.get("password"))
                if not result:
                    self._send_json(401, {"error": "invalid_credentials_or_rate_limited"}); return
                self._audit_auth_event("dashboard.auth.login_succeeded")
                cookie = ("aha_dashboard_session=" + result["session_id"] +
                    "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" + str(auth_manager.session_ttl))
                self._send_json(200, {"authenticated": True, "role": result["role"],
                    "csrf_token": result["csrf_token"]}, {"Set-Cookie": cookie})
                return
            if self.path == "/api/auth/logout":
                cookie = self.headers.get("Cookie", "")
                csrf = self.headers.get("X-CSRF-Token", "")
                if not auth_manager.logout(cookie, csrf):
                    self._send_json(403, {"error": "invalid_session_or_csrf"}); return
                self._audit_auth_event("dashboard.auth.logout")
                self._send_json(200, {"authenticated": False},
                    {"Set-Cookie": "aha_dashboard_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"})
                return
            if self.path not in {"/api/findings/status", "/api/recon/schedule",
                                 "/api/recon/notifications/deliver", "/api/ecosystem/review",
                                  "/api/ecosystem/notifications/acknowledge"}:
                self.send_error(404); return
            if not self._operator_session():
                return
            controller = MasterController(database_path())
            if self.path == "/api/findings/status":
                finding_id, status = payload.get("finding_id"), payload.get("status")
                reason = payload.get("reason", "")
                if (not isinstance(finding_id, str) or not 1 <= len(finding_id) <= 64 or
                    not isinstance(status, str) or not isinstance(reason, str) or len(reason) > 1000):
                    self._send_json(400, {"error": "invalid_finding_status_request"}); return
                before = controller.database.get_finding(finding_id)
                if before is None:
                    self._send_json(404, {"error": "finding_not_found"}); return
                try:
                    controller.database.update_finding_status(finding_id, status,
                        actor="dashboard-operator", reason=reason)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)}); return
                controller.database.add_audit_event("dashboard.finding.status_changed",
                    "Finding " + finding_id + " changed from " + before["status"] + " to " + status + ".",
                    datetime.now(timezone.utc).isoformat())
                self._send_json(200, {"updated": True, "finding": controller.database.get_finding(finding_id)})
                return
            if self.path == "/api/recon/schedule":
                schedule_id, enabled, namespace = payload.get("schedule_id"), payload.get("enabled"), payload.get("namespace")
                if (not isinstance(schedule_id, str) or not 1 <= len(schedule_id) <= 64 or
                    not isinstance(namespace, str) or not namespace.strip() or len(namespace) > 200 or
                    type(enabled) is not bool):
                    self._send_json(400, {"error": "invalid_schedule_request"}); return
                from ai_hacking_agent.core.recon_automation import set_schedule_enabled
                if not set_schedule_enabled(controller.database, schedule_id, enabled, namespace=namespace.strip()):
                    self._send_json(404, {"error": "schedule_not_found"}); return
                controller.database.add_audit_event("dashboard.recon.schedule_changed",
                    "Recon schedule " + schedule_id + " enabled=" + str(enabled) + ".",
                    datetime.now(timezone.utc).isoformat())
                self._send_json(200, {"updated": True, "schedule_id": schedule_id, "enabled": enabled})
                return
            if self.path == "/api/recon/notifications/deliver":
                ids, namespace = payload.get("notification_ids"), payload.get("namespace")
                if (not isinstance(ids, list) or not 1 <= len(ids) <= 100 or any(
                    not isinstance(value, str) or not 1 <= len(value) <= 64 for value in ids
                ) or not isinstance(namespace, str) or not namespace.strip() or len(namespace) > 200):
                    self._send_json(400, {"error": "invalid_notification_request"}); return
                from ai_hacking_agent.core.recon_automation import mark_notifications_delivered
                changed = mark_notifications_delivered(controller.database, ids, namespace=namespace.strip())
                controller.database.add_audit_event("dashboard.recon.notifications_acknowledged",
                    "Operator acknowledged " + str(changed["marked_delivered"]) + " notification(s) in one namespace.",
                    datetime.now(timezone.utc).isoformat())
                self._send_json(200, {"updated": changed["marked_delivered"], "notification_ids": ids})
                return
            if self.path == "/api/ecosystem/review":
                candidate_id, decision = payload.get("candidate_id"), payload.get("decision")
                if (not isinstance(candidate_id, str) or not 1 <= len(candidate_id) <= 64
                        or not isinstance(decision, str) or decision not in {"reviewed", "approved", "rejected"}):
                    self._send_json(400, {"error": "invalid_candidate_review"}); return
                try:
                    changed = controller.database.review_discovery_candidate(
                        candidate_id, decision, actor="dashboard-operator",
                        reason="Reviewed in authenticated dashboard.")
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)}); return
                if not changed:
                    self._send_json(404, {"error": "candidate_not_found"}); return
                self._send_json(200, {"updated": True, "candidate_id": candidate_id, "decision": decision})
                return
            if self.path == "/api/ecosystem/notifications/acknowledge":
                notification_id = payload.get("notification_id")
                if not isinstance(notification_id, str) or not 1 <= len(notification_id) <= 64:
                    self._send_json(400, {"error": "invalid_discovery_notification"}); return
                try:
                    changed = controller.database.acknowledge_discovery_notification(
                        notification_id, actor="dashboard-operator")
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)}); return
                if not changed:
                    self._send_json(404, {"error": "discovery_notification_not_found_or_acknowledged"}); return
                self._send_json(200, {"updated": True, "notification_id": notification_id})
                return
        def do_PUT(self): self.send_error(405)
        def do_DELETE(self): self.send_error(405)
        def log_message(self, *args): return
    if host == "::1":
        class IPv6LoopbackHTTPServer(ThreadingHTTPServer):
            address_family = socket.AF_INET6
        return IPv6LoopbackHTTPServer((host, port), Handler)
    return ThreadingHTTPServer((host, port), Handler)


def serve_dashboard(host: str = "127.0.0.1", port: int = 8765) -> None:
    if not isinstance(port, int) or isinstance(port, bool) or not 1024 <= port <= 65535:
        raise ValueError("Port must be between 1024 and 65535.")
    server = create_dashboard_server(host, port)
    print(f"Local dashboard: http://{host}:{port} (loopback only; viewer by default)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
