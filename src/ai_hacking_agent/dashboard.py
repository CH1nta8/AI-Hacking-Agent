"""Read-only local dashboard bound exclusively to loopback."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ai_hacking_agent.config import database_path
from ai_hacking_agent.core.controller import MasterController
from ai_hacking_agent.core.orchestrator import Orchestrator

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>AI Hacking Agent</title><style>
:root{color-scheme:dark}body{font:15px system-ui;max-width:1200px;margin:32px auto;padding:0 18px;background:#101722;color:#e7edf5}header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}.muted{color:#9eacbd}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:22px 0}.card{background:#1b2838;border:1px solid #344459;border-radius:12px;padding:16px}.metric{font-size:28px;font-weight:700}.toolbar{display:flex;gap:10px;flex-wrap:wrap;margin:12px 0}input,select,button{background:#101722;color:#e7edf5;border:1px solid #52647b;border-radius:7px;padding:9px}button{cursor:pointer}table{width:100%;border-collapse:collapse;display:block;overflow-x:auto}td,th{text-align:left;padding:10px;border-bottom:1px solid #344459;white-space:nowrap}th{color:#9eacbd}pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:240px;overflow:auto}.pill{border-radius:30px;background:#344459;padding:3px 8px;font-size:12px}.section{margin-top:18px}
</style></head><body><header><div><h1>AI Hacking Agent</h1><p class="muted">Local operations console · read-only · no scans are started from this page</p></div><button id="refresh">Refresh data</button></header>
<div class="grid"><section class="card"><div class="muted">Total findings</div><div class="metric" id="total">—</div></section><section class="card"><div class="muted">High / Critical</div><div class="metric" id="high">—</div></section><section class="card"><div class="muted">Confirmed</div><div class="metric" id="confirmed">—</div></section><section class="card"><div class="muted">Registered agents</div><div class="metric" id="agents">—</div></section><section class="card"><div class="muted">Audit chain</div><div class="metric" id="integrity">—</div><div class="muted" id="integrity-detail"></div></section></div>
<section class="card"><h2>Findings</h2><div class="toolbar"><input id="search" placeholder="Search title or target"><select id="status"><option value="">All statuses</option><option>new</option><option>triaged</option><option>confirmed</option><option>false-positive</option><option>accepted</option><option>submitted</option><option>closed</option></select></div><div id="table" class="muted">Loading findings…</div></section>
<div class="grid"><section class="card"><h2>Registered agents</h2><div id="agent-list" class="muted">Loading…</div></section><section class="card"><h2>Recent audit events</h2><pre id="audit">Loading…</pre></section></div>
<script>
let findings=[],agents=[];
const el=id=>document.getElementById(id);
function cell(value){const td=document.createElement('td');td.textContent=String(value??'');return td}
function render(){const q=el('search').value.toLowerCase(),s=el('status').value;const rows=findings.filter(x=>(!s||x.status===s)&&(!q||String(x.title+' '+x.target).toLowerCase().includes(q)));const table=document.createElement('table');const head=document.createElement('tr');['Title','Target','Severity','Status','Updated'].forEach(x=>{const th=document.createElement('th');th.textContent=x;head.append(th)});const thead=document.createElement('thead');thead.append(head);table.append(thead);const body=document.createElement('tbody');rows.forEach(x=>{const tr=document.createElement('tr');[x.title,x.target,x.severity,x.status,x.updated_at||x.created_at].forEach(v=>tr.append(cell(v)));body.append(tr)});table.append(body);el('table').replaceChildren(table);if(!rows.length)el('table').textContent='No findings match this filter.'}
async function load(){const [f,a,u,v]=await Promise.all([fetch('/api/findings'),fetch('/api/agents'),fetch('/api/audit'),fetch('/api/audit/verify')]);findings=await f.json();agents=await a.json();const audit=await u.json();const integrity=await v.json();el('total').textContent=findings.length;el('high').textContent=findings.filter(x=>['high','critical'].includes(x.severity)).length;el('confirmed').textContent=findings.filter(x=>x.status==='confirmed').length;el('agents').textContent=agents.length;el('integrity').textContent=integrity.valid?'VALID':'INVALID';el('integrity-detail').textContent=integrity.checked+' events checked';el('agent-list').textContent=agents.map(x=>x.name+' — '+x.description).join('\\n');el('audit').textContent=JSON.stringify(audit,null,2);render()}
el('refresh').addEventListener('click',()=>load().catch(e=>alert('Refresh failed: '+e)));el('search').addEventListener('input',render);el('status').addEventListener('change',render);load().catch(e=>el('table').textContent='Dashboard error: '+e);
</script></body></html>"""

def serve_dashboard(host: str = "127.0.0.1", port: int = 8765) -> None:
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Dashboard may only bind to loopback.")
    if not isinstance(port, int) or isinstance(port, bool) or not 1024 <= port <= 65535:
        raise ValueError("Port must be between 1024 and 65535.")
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            controller = MasterController(database_path())
            if self.path == "/":
                body, kind = PAGE.encode(), "text/html; charset=utf-8"
            elif self.path == "/api/findings":
                body, kind = json.dumps(controller.database.list_findings()).encode(), "application/json"
            elif self.path == "/api/audit":
                body, kind = json.dumps(controller.database.list_audit_events(50)).encode(), "application/json"
            elif self.path == "/api/audit/verify":
                body, kind = json.dumps(controller.database.verify_audit_chain()).encode(), "application/json"
            elif self.path == "/api/agents":
                body, kind = json.dumps(Orchestrator(controller).list_agents()).encode(), "application/json"
            else:
                self.send_error(404); return
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
            self.end_headers(); self.wfile.write(body)
        def do_POST(self): self.send_error(405)
        def do_PUT(self): self.send_error(405)
        def do_DELETE(self): self.send_error(405)
        def log_message(self, *args): return
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"Read-only dashboard: http://{host}:{port} (loopback only)")
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
