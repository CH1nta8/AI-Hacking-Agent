"""Read-only local dashboard bound exclusively to loopback."""
import json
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


def build_findings_dashboard_data(database) -> list[dict]:
    """Return finding metadata only; evidence and descriptions stay out of the unauthenticated UI API."""
    return database.list_finding_summaries(limit=1000)


def build_ecosystem_dashboard_data(database) -> dict:
    """Expose a bounded, read-only projection of human-reviewed discovery candidates."""
    candidates = database.list_discovery_candidates()[:200]
    changes = database.list_discovery_changes(limit=100)
    return {
        "summary": {
            "total": len(candidates),
            "pending": sum(1 for x in candidates if x["review_status"] == "pending"),
            "approved": sum(1 for x in candidates if x["review_status"] == "approved"),
            "rejected": sum(1 for x in candidates if x["review_status"] == "rejected"),
            "recent_changes": len(changes),
        },
        "candidates": [{
            "full_name": x["full_name"], "url": x["url"],
            "review_status": x["review_status"], "first_seen": x["first_seen"],
            "last_seen": x["last_seen"], "change_count": x["change_count"],
        } for x in candidates],
        "changes": [{
            "full_name": x["full_name"], "changed_at": x["changed_at"],
        } for x in changes],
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
:root{color-scheme:dark}body{font:15px system-ui;max-width:1200px;margin:32px auto;padding:0 18px;background:#101722;color:#e7edf5}header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}.muted{color:#9eacbd}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:22px 0}.card{background:#1b2838;border:1px solid #344459;border-radius:12px;padding:16px}.metric{font-size:28px;font-weight:700}.toolbar{display:flex;gap:10px;flex-wrap:wrap;margin:12px 0}input,select,button{background:#101722;color:#e7edf5;border:1px solid #52647b;border-radius:7px;padding:9px}button{cursor:pointer}table{width:100%;border-collapse:collapse;display:block;overflow-x:auto}td,th{text-align:left;padding:10px;border-bottom:1px solid #344459;white-space:nowrap}th{color:#9eacbd}pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:240px;overflow:auto}.pill{border-radius:30px;background:#344459;padding:3px 8px;font-size:12px}.section{margin-top:18px}#recon-graph svg{display:block;max-width:100%;height:auto;min-height:280px;background:#121d2a;border:1px solid #344459;border-radius:10px}#recon-graph g{cursor:pointer}#recon-graph g:focus{outline:none}#recon-graph g:focus circle{stroke:#fff;stroke-width:3}
</style></head><body><header><div><h1>AI Hacking Agent</h1><p class="muted">Local operations console · read-only · no scans are started from this page</p></div><button id="refresh">Refresh data</button></header>
<div class="grid"><section class="card"><div class="muted">Total findings</div><div class="metric" id="total">—</div></section><section class="card"><div class="muted">High / Critical</div><div class="metric" id="high">—</div></section><section class="card"><div class="muted">Confirmed</div><div class="metric" id="confirmed">—</div></section><section class="card"><div class="muted">Registered agents</div><div class="metric" id="agents">—</div></section><section class="card"><div class="muted">Audit chain</div><div class="metric" id="integrity">—</div><div class="muted" id="integrity-detail"></div></section></div>
<section class="card"><h2>Findings</h2><div class="toolbar"><input id="search" placeholder="Search title or target"><select id="status"><option value="">All statuses</option><option>new</option><option>triaged</option><option>confirmed</option><option>false-positive</option><option>accepted</option><option>submitted</option><option>closed</option></select></div><div id="table" class="muted">Loading findings…</div></section>
<section class="card section"><h2>Bug Bounty Programs</h2><p class="muted">Read-only program lifecycle, run and durable queue overview. Authorization records, assignment payloads, finding evidence and job contents are not exposed.</p><div id="bounty-summary" class="grid"></div><div id="bounty-programs" class="muted">Loading programs…</div></section>
<section class="card section"><h2>Agent Engine Runs</h2><p class="muted">Read-only lifecycle monitor. Task payloads, results, authorization details, and event payloads are not exposed.</p><div id="engine-summary" class="grid"></div><div id="engine-runs" class="muted">Loading runs…</div></section><div class="grid"><section class="card"><h2>Registered agents</h2><div id="agent-list" class="muted">Loading…</div></section><section class="card"><h2>Recent audit events</h2><pre id="audit">Loading…</pre></section></div>
<section class="card section"><h2>Open-Source Ecosystem Discovery</h2><p class="muted">Read-only review queue. Discovery candidates are metadata-only and require human review before approval or integration.</p><div id="ecosystem-summary" class="grid"></div><div class="grid"><section><h3>Candidate review queue</h3><div id="ecosystem-candidates" class="muted">Loading…</div></section><section><h3>Recent repository changes</h3><div id="ecosystem-changes" class="muted">—</div></section></div></section>
<section class="card section"><h2>Recon Asset Intelligence</h2><p class="muted">Read-only view. Enter the authorization ID or isolated program UUID used as the asset-history namespace.</p><div class="toolbar"><input id="namespace" maxlength="200" list="namespace-options" placeholder="Authorization ID / Program UUID"><datalist id="namespace-options"></datalist><button id="load-recon">Load recon data</button></div><div id="recon-summary" class="grid"></div><div class="card section"><h3>Interactive relationship graph</h3><p class="muted">Bounded SVG view. Select a node to inspect its scope and observation metadata.</p><div id="recon-graph" role="region" aria-label="Asset relationship graph" class="muted">Load a namespace to visualize relationships.</div><div id="recon-node-detail" class="muted" aria-live="polite"></div></div><div class="grid"><section><h3>Asset graph</h3><div id="recon-assets" class="muted">Enter a namespace to load.</div></section><section><h3>Change timeline</h3><div id="recon-events" class="muted">—</div></section><section><h3>Asset relationships</h3><div id="recon-edges" class="muted">—</div></section></div><div class="grid"><section><h3>Provider health</h3><div id="recon-providers" class="muted">—</div></section><section><h3>Schedules</h3><div id="recon-schedules" class="muted">—</div></section><section><h3>Notifications</h3><div id="recon-notifications" class="muted">—</div></section></div></section>
<script>
let findings=[],agents=[];
const el=id=>document.getElementById(id);
function cell(value){const td=document.createElement('td');td.textContent=String(value??'');return td}
function render(){const q=el('search').value.toLowerCase(),s=el('status').value;const rows=findings.filter(x=>(!s||x.status===s)&&(!q||String(x.title+' '+x.target).toLowerCase().includes(q)));const table=document.createElement('table');const head=document.createElement('tr');['Title','Target','Severity','Status','Evidence items','Updated'].forEach(x=>{const th=document.createElement('th');th.textContent=x;head.append(th)});const thead=document.createElement('thead');thead.append(head);table.append(thead);const body=document.createElement('tbody');rows.forEach(x=>{const tr=document.createElement('tr');[x.title,x.target,x.severity,x.status,x.evidence_count,x.updated_at||x.created_at].forEach(v=>tr.append(cell(v)));body.append(tr)});table.append(body);el('table').replaceChildren(table);if(!rows.length)el('table').textContent='No findings match this filter.'}
async function load(){const [f,a,u,v]=await Promise.all([fetch('/api/findings'),fetch('/api/agents'),fetch('/api/audit'),fetch('/api/audit/verify')]);findings=await f.json();agents=await a.json();const audit=await u.json();const integrity=await v.json();el('total').textContent=findings.length;el('high').textContent=findings.filter(x=>['high','critical'].includes(x.severity)).length;el('confirmed').textContent=findings.filter(x=>x.status==='confirmed').length;el('agents').textContent=agents.length;el('integrity').textContent=integrity.valid?'VALID':'INVALID';el('integrity-detail').textContent=integrity.checked+' events checked';el('agent-list').textContent=agents.map(x=>x.name+' — '+x.description).join('\\n');el('audit').textContent=JSON.stringify(audit,null,2);render()}
function renderItems(id,items,fields){const root=el(id);root.replaceChildren();if(!items.length){root.textContent='No records.';return}items.slice(0,100).forEach(item=>{const card=document.createElement('div');card.className='card';fields.forEach(([label,key])=>{const line=document.createElement('div');line.textContent=label+': '+String(item[key]??'—');card.append(line)});root.append(card)})}
async function loadBugBounty(){
 const response=await fetch('/api/bug-bounty');if(!response.ok)throw new Error('Bug bounty endpoint returned '+response.status);
 const data=await response.json();el('bounty-summary').textContent=data.available?JSON.stringify(data.summary):'No program catalog is available yet.';
 const root=el('bounty-programs');root.replaceChildren();
 if(!data.programs.length){root.textContent='No registered bounty programs.';return}
 data.programs.forEach(program=>{
  const card=document.createElement('div');card.className='card';
  const heading=document.createElement('div');heading.textContent=program.name+' — '+program.state;card.append(heading);
  const target=document.createElement('div');target.className='muted';target.textContent='Target: '+program.target+' · Program: '+program.program_id;card.append(target);
  const stats=document.createElement('div');stats.textContent='Runs: '+program.run_count+' · Latest: '+(program.latest_run?program.latest_run.status:'none')+' · Queue: '+JSON.stringify(program.queue);card.append(stats);
  const updated=document.createElement('div');updated.className='muted';updated.textContent='Updated '+program.updated_at;card.append(updated);
  root.append(card);
 });
}
async function loadEngine(){
 const response=await fetch('/api/engine/runs');if(!response.ok)throw new Error('Engine endpoint returned '+response.status);
 const data=await response.json();el('engine-summary').textContent=data.available?JSON.stringify(data.summary):'No run database is available yet.';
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
async function loadEcosystem(){const response=await fetch('/api/ecosystem');if(!response.ok)throw new Error('Ecosystem endpoint returned '+response.status);const data=await response.json();el('ecosystem-summary').textContent=JSON.stringify(data.summary);renderItems('ecosystem-candidates',data.candidates,[['Repository','full_name'],['Review state','review_status'],['Changes','change_count'],['Last seen','last_seen']]);renderItems('ecosystem-changes',data.changes,[['Repository','full_name'],['Changed','changed_at']])}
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
async function loadRecon(){const ns=el('namespace').value.trim();if(!ns){el('recon-summary').textContent='Namespace is required.';return}const response=await fetch('/api/recon?namespace='+encodeURIComponent(ns));if(!response.ok)throw new Error('Recon endpoint returned '+response.status);const data=await response.json();el('recon-summary').textContent=JSON.stringify(data.summary);renderItems('recon-assets',data.assets,[['Asset','asset'],['Type','type'],['Role','role'],['Scope','scope_status'],['Authorized','authorized'],['Last observed','last_observed']]);renderItems('recon-events',data.events,[['Event','event_type'],['Asset','asset'],['Changed','changed_at'],['Scope','scope_status']]);renderItems('recon-edges',data.edges,[['Source','source'],['Relationship','relation'],['Target','target'],['Endpoint scopes','source_scope']]);renderItems('recon-providers',data.providers,[['Provider','provider'],['Health','health'],['Last status','last_status'],['Failures','consecutive_failures'],['Next allowed','next_allowed_at']]);renderItems('recon-schedules',data.schedules,[['Target','target'],['Enabled','enabled'],['Interval seconds','interval_seconds'],['Last status','last_status'],['Next run','next_run_at']]);renderItems('recon-notifications',data.notifications,[['Event','event_type'],['Asset','asset'],['Delivered','delivered'],['Created','created_at']])}
el('refresh').addEventListener('click',()=>Promise.all([load(),loadEngine(),loadBugBounty()]).catch(e=>alert('Refresh failed: '+e)));el('search').addEventListener('input',render);el('status').addEventListener('change',render);el('load-recon').addEventListener('click',()=>loadRecon().catch(e=>el('recon-summary').textContent='Recon error: '+e));loadEcosystem().catch(()=>{});loadEngine().catch(()=>{});loadBugBounty().catch(()=>{});loadNamespaces().catch(()=>{});load().catch(e=>el('table').textContent='Dashboard error: '+e);
</script></body></html>"""

def create_dashboard_server(host: str = "127.0.0.1", port: int = 0):
    """Build a loopback-only read-only server; port=0 supports embedded/test use."""
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Dashboard may only bind to loopback.")
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        raise ValueError("Port must be between 0 and 65535.")
    class Handler(BaseHTTPRequestHandler):
        def _request_origin_allowed(self):
            from urllib.parse import urlsplit
            host = self.headers.get("Host", "").strip().lower()
            port = self.server.server_address[1]
            allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
            if host not in allowed_hosts:
                self.send_error(400, "Invalid Host header")
                return False
            origin = self.headers.get("Origin")
            if origin:
                parsed = urlsplit(origin)
                if parsed.scheme != "http" or parsed.netloc.lower() != host:
                    self.send_error(403, "Cross-origin dashboard requests are not allowed")
                    return False
            return True

        def do_GET(self):
            if not self._request_origin_allowed():
                return
            controller = MasterController(database_path())
            from urllib.parse import parse_qs, urlsplit
            request = urlsplit(self.path)
            if request.path == "/":
                body, kind = PAGE.encode(), "text/html; charset=utf-8"
            elif request.path == "/api/bug-bounty":
                root = Path(database_path()).expanduser().parent / "bug-bounty"
                body, kind = json.dumps(build_bug_bounty_dashboard_data(
                    root / "master.sqlite3", root / "programs")).encode(), "application/json"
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
        def do_POST(self): self.send_error(405)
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
    print(f"Read-only dashboard: http://{host}:{port} (loopback only)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
