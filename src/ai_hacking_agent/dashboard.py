"""Read-only dashboard bound exclusively to loopback."""
import json
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from ai_hacking_agent.config import database_path
from ai_hacking_agent.core.controller import MasterController
PAGE="""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>AI Hacking Agent</title><style>body{font:15px system-ui;max-width:1100px;margin:36px auto;padding:0 18px;background:#101722;color:#e7edf5}.muted{color:#9eacbd}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px}.card{background:#1b2838;border:1px solid #344459;border-radius:12px;padding:16px}pre{white-space:pre-wrap;overflow-wrap:anywhere}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:8px;border-bottom:1px solid #344459}</style></head><body><h1>AI Hacking Agent</h1><p class="muted">Local read-only dashboard. It does not start scans.</p><div class="grid"><section class="card"><h2>Runtime</h2><pre id="status">Loading</pre></section><section class="card"><h2>Findings JSON</h2><pre id="findings">Loading</pre></section><section class="card"><h2>Recent audit</h2><pre id="audit">Loading</pre></section></div><script>async function load(){for(const id of ['status','findings','audit']){let r=await fetch('/api/'+id);document.getElementById(id).textContent=JSON.stringify(await r.json(),null,2)}}load().catch(e=>document.body.append(String(e)))</script></body></html>"""
def serve_dashboard(host:str="127.0.0.1",port:int=8765)->None:
    if host not in {"127.0.0.1","::1","localhost"}: raise ValueError("Dashboard may only bind to loopback.")
    if not isinstance(port,int) or isinstance(port,bool) or not 1024<=port<=65535: raise ValueError("Port must be 1024..65535.")
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            db=MasterController(database_path()).database
            if self.path=="/": body,kind=PAGE.encode(),"text/html; charset=utf-8"
            elif self.path=="/api/status": body,kind=json.dumps({"status":"local","read_only":True}).encode(),"application/json"
            elif self.path=="/api/findings": body,kind=json.dumps(db.list_findings()).encode(),"application/json"
            elif self.path=="/api/audit": body,kind=json.dumps(db.list_audit_events(50)).encode(),"application/json"
            else: self.send_error(404); return
            self.send_response(200); self.send_header("Content-Type",kind); self.send_header("Content-Length",str(len(body))); self.send_header("Cache-Control","no-store"); self.send_header("X-Content-Type-Options","nosniff"); self.end_headers(); self.wfile.write(body)
        def do_POST(self): self.send_error(405)
        def do_PUT(self): self.send_error(405)
        def do_DELETE(self): self.send_error(405)
        def log_message(self,*args): return
    server=ThreadingHTTPServer((host,port),Handler)
    print(f"Read-only dashboard: http://{host}:{port} (loopback only)")
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
