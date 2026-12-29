"""Master bug-bounty program registry and isolated execution controller."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json, os, sqlite3
from pathlib import Path
from uuid import UUID, uuid4
from ai_hacking_agent.core.collaboration import CollaborationController
from ai_hacking_agent.core.orchestrator import Orchestrator
from ai_hacking_agent.core.program import ProgramContext
from ai_hacking_agent.core.task_contract import validate_team_plan
from ai_hacking_agent.models import AuthorizationRecord
from ai_hacking_agent.policy.authorization import validate_authorization
from ai_hacking_agent.policy.scope import ScopePolicy

class BugBountyStore:
    """Metadata-only catalog. Authorization records/evidence are never persisted."""
    def __init__(self,path):
        self.path=str(path); Path(self.path).expanduser().parent.mkdir(parents=True,exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
            CREATE TABLE IF NOT EXISTS bounty_programs(program_id TEXT PRIMARY KEY,name TEXT NOT NULL,target TEXT NOT NULL,authorization_id TEXT NOT NULL,state TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS idx_bounty_programs_updated ON bounty_programs(updated_at DESC);
            CREATE TABLE IF NOT EXISTS bounty_runs(run_id TEXT PRIMARY KEY,program_id TEXT NOT NULL,status TEXT NOT NULL,started_at TEXT NOT NULL,finished_at TEXT NOT NULL,assignment_count INTEGER NOT NULL,finding_ids_json TEXT NOT NULL,result_json TEXT NOT NULL,FOREIGN KEY(program_id) REFERENCES bounty_programs(program_id));
            CREATE INDEX IF NOT EXISTS idx_bounty_runs_program ON bounty_runs(program_id,started_at DESC);
            """)
        if os.name=="posix" and self.path!=":memory:":
            try: os.chmod(self.path,0o600)
            except OSError: pass
    def connect(self):
        db=sqlite3.connect(self.path,timeout=15); db.row_factory=sqlite3.Row
        db.execute("PRAGMA busy_timeout=15000"); db.execute("PRAGMA foreign_keys=ON"); return db
    def register(self,name,target,authorization:AuthorizationRecord,program_id=None):
        validate_authorization(authorization)
        if not isinstance(name,str) or not name.strip() or len(name.strip())>160: raise ValueError("Program name must contain 1 to 160 characters.")
        if not isinstance(target,str) or not target.strip() or len(target)>253: raise ValueError("Program target must be a hostname or IP address.")
        decision=ScopePolicy().check(target,authorization.in_scope,authorization.out_of_scope,authorized=True)
        if not decision.allowed: raise ValueError("Program target is not authorized: "+decision.reason)
        pid=str(UUID(program_id)) if program_id else str(uuid4()); now=datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            if db.execute("SELECT 1 FROM bounty_programs WHERE program_id=?",(pid,)).fetchone(): raise ValueError("Program ID already exists.")
            db.execute("INSERT INTO bounty_programs VALUES(?,?,?,?,?,?,?)",(pid,name.strip(),decision.normalized_target,authorization.authorization_id,"ready",now,now))
        return self.get_program(pid)
    def get_program(self,program_id):
        try: pid=str(UUID(program_id))
        except (ValueError,TypeError,AttributeError): return None
        with self.connect() as db: row=db.execute("SELECT * FROM bounty_programs WHERE program_id=?",(pid,)).fetchone()
        return dict(row) if row else None
    def list_programs(self,limit=100):
        if not isinstance(limit,int) or isinstance(limit,bool) or not 1<=limit<=500: raise ValueError("limit must be between 1 and 500.")
        with self.connect() as db: rows=db.execute("SELECT * FROM bounty_programs ORDER BY updated_at DESC LIMIT ?",(limit,)).fetchall()
        return [dict(x) for x in rows]
    def record_run(self,pid,result,count,started):
        rid=str(uuid4()); finished=datetime.now(timezone.utc).isoformat(); ids=result.get("finding_ids",[])
        if not isinstance(ids,list): ids=[]
        summary={"status":result.get("status","error"),"assignment_statuses":result.get("assignment_statuses",{}),"finding_count":len(ids),"collaboration_mode":result.get("collaboration_mode")}
        with self.connect() as db:
            db.execute("INSERT INTO bounty_runs VALUES(?,?,?,?,?,?,?,?)",(rid,pid,summary["status"],started,finished,count,json.dumps(ids[:1000]),json.dumps(summary,sort_keys=True)))
            db.execute("UPDATE bounty_programs SET state=?,updated_at=? WHERE program_id=?",(summary["status"],finished,pid))
        return {"run_id":rid,**summary,"finding_ids":ids[:1000]}
    def list_runs(self,program_id=None,limit=100):
        if not isinstance(limit,int) or isinstance(limit,bool) or not 1<=limit<=500: raise ValueError("limit must be between 1 and 500.")
        with self.connect() as db:
            if program_id is None:
                rows = db.execute(
                    "SELECT * FROM bounty_runs ORDER BY started_at DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                pid = str(UUID(program_id))
                rows = db.execute(
                    "SELECT * FROM bounty_runs WHERE program_id=? ORDER BY started_at DESC LIMIT ?",
                    (pid, limit),
                ).fetchall()
        result=[]
        for row in rows:
            item=dict(row); item["finding_ids"]=json.loads(item.pop("finding_ids_json")); item["summary"]=json.loads(item.pop("result_json")); result.append(item)
        return result

class BugBountyController:
    """Coordinates independently authorized programs and specialist workflows."""
    def __init__(self,store:BugBountyStore,data_root,max_programs=20,max_workers=5):
        if not 1<=max_programs<=20 or not 1<=max_workers<=5: raise ValueError("max_programs must be 1..20 and max_workers 1..5.")
        self.store,self.data_root=store,Path(data_root).expanduser(); self.max_programs,self.max_workers=max_programs,max_workers
    def run_program(self,program_id,authorization:AuthorizationRecord,assignments):
        program=self.store.get_program(program_id)
        if program is None: return {"status":"rejected","reason":"Unknown program ID."}
        started=datetime.now(timezone.utc).isoformat()
        try:
            validate_authorization(authorization)
            if authorization.authorization_id!=program["authorization_id"]: raise ValueError("Authorization does not match the registered program.")
            decision=ScopePolicy().check(program["target"],authorization.in_scope,authorization.out_of_scope,authorized=True)
            if not decision.allowed: raise ValueError("Registered target is no longer authorized: "+decision.reason)
            plan=validate_team_plan(assignments)
        except (TypeError,ValueError) as exc: return {"status":"blocked","program_id":program["program_id"],"reason":str(exc)}
        context=ProgramContext(program["name"],authorization.authorization_id,program_id=program["program_id"])
        specialist=Orchestrator.for_program(context,self.data_root)
        result=CollaborationController(specialist).run_team(decision.normalized_target,authorization,assignments)
        return {"program_id":program["program_id"],"program_name":program["name"],"target":decision.normalized_target,**self.store.record_run(program["program_id"],result,len(plan),started),"execution":result}
    def run_parallel(self,jobs,max_workers=None):
        if not isinstance(jobs,list) or not jobs or len(jobs)>self.max_programs: raise ValueError(f"Provide 1 to {self.max_programs} program jobs.")
        workers=self.max_workers if max_workers is None else max_workers
        if not isinstance(workers,int) or isinstance(workers,bool) or not 1<=workers<=self.max_workers: raise ValueError(f"max_workers must be between 1 and {self.max_workers}.")
        prepared=[]; seen=set()
        for job in jobs:
            if not isinstance(job,dict): raise ValueError("Each program job must be an object.")
            auth=job.get("authorization")
            if not isinstance(auth,AuthorizationRecord): raise ValueError("Each job requires an AuthorizationRecord.")
            pid=str(UUID(job.get("program_id","")))
            if pid in seen: raise ValueError("Duplicate program IDs are not allowed.")
            seen.add(pid); validate_authorization(auth)
            decision=ScopePolicy().check(job.get("target"),auth.in_scope,auth.out_of_scope,authorized=True)
            if not decision.allowed: raise ValueError("Program target is not authorized: "+decision.reason)
            validate_team_plan(job.get("assignments")); existing=self.store.get_program(pid)
            if existing and (existing["authorization_id"]!=auth.authorization_id or existing["target"]!=decision.normalized_target): raise ValueError("Registered program authorization or target mismatch.")
            prepared.append((pid,job,auth,decision.normalized_target,existing))
        for pid,job,auth,target,existing in prepared:
            if existing is None: self.store.register(job.get("program_name","Program "+pid[:8]),target,auth,pid)
        output={}
        with ThreadPoolExecutor(max_workers=min(workers,len(prepared))) as pool:
            futures={pool.submit(self.run_program,pid,auth,job["assignments"]):pid for pid,job,auth,_,_ in prepared}
            for future in as_completed(futures):
                pid=futures[future]
                try: output[pid]=future.result()
                except Exception as exc: output[pid]={"program_id":pid,"status":"error","reason":"Program execution failed.","error_type":type(exc).__name__}
        return [output[pid] for pid,_,_,_,_ in prepared]
