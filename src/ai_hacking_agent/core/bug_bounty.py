"""Master bug-bounty program registry and isolated execution controller."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib, json, os, sqlite3, threading
from pathlib import Path
from uuid import UUID, uuid4
from ai_hacking_agent.core.collaboration import CollaborationController
from ai_hacking_agent.core.orchestrator import Orchestrator
from ai_hacking_agent.core.program import ProgramContext
from ai_hacking_agent.core.bounty_queue import ProgramQueueStore
from ai_hacking_agent.core.task_contract import validate_team_plan
from ai_hacking_agent.core.assessment_pipeline import build_assessment_assignments, generate_assessment_report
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
            CREATE TABLE IF NOT EXISTS bounty_program_events(
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                program_id TEXT NOT NULL,
                previous_state TEXT NOT NULL,
                new_state TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(program_id) REFERENCES bounty_programs(program_id)
            );
            CREATE INDEX IF NOT EXISTS idx_bounty_program_events_program
                ON bounty_program_events(program_id,event_id DESC);
            CREATE TABLE IF NOT EXISTS bounty_runs(run_id TEXT PRIMARY KEY,program_id TEXT NOT NULL,status TEXT NOT NULL,started_at TEXT NOT NULL,finished_at TEXT NOT NULL,assignment_count INTEGER NOT NULL,finding_ids_json TEXT NOT NULL,result_json TEXT NOT NULL,FOREIGN KEY(program_id) REFERENCES bounty_programs(program_id));
            CREATE INDEX IF NOT EXISTS idx_bounty_runs_program ON bounty_runs(program_id,started_at DESC);
            CREATE TABLE IF NOT EXISTS cross_program_fingerprints(
                fingerprint TEXT PRIMARY KEY, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                occurrence_count INTEGER NOT NULL DEFAULT 0, program_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS cross_program_finding_links(
                program_id TEXT NOT NULL, finding_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
                indexed_at TEXT NOT NULL, PRIMARY KEY(program_id,finding_id),
                FOREIGN KEY(program_id) REFERENCES bounty_programs(program_id),
                FOREIGN KEY(fingerprint) REFERENCES cross_program_fingerprints(fingerprint)
            );
            CREATE INDEX IF NOT EXISTS idx_cross_program_links_fingerprint
                ON cross_program_finding_links(fingerprint);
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
        return {"run_id":rid,**summary,"finding_ids":ids[:1000]}
    def set_program_state(self, program_id, state):
        """Change program lifecycle with an append-only state transition record."""
        allowed = {"active", "paused", "archived"}
        if state not in allowed:
            raise ValueError("State must be active, paused, or archived.")
        pid = str(UUID(program_id))
        now = datetime.now(timezone.utc).isoformat()
        transitions = {
            "ready": {"active", "paused", "archived"},
            "active": {"paused", "archived"},
            "paused": {"active", "archived"},
            "archived": set(),
        }
        with self.connect() as db:
            row = db.execute("SELECT state FROM bounty_programs WHERE program_id=?", (pid,)).fetchone()
            if row is None:
                raise ValueError("Unknown program ID.")
            previous = row["state"]
            if previous == state:
                return self.get_program(pid)
            if state not in transitions.get(previous, set()):
                raise ValueError("Invalid lifecycle transition: " + previous + " -> " + state)
            db.execute("UPDATE bounty_programs SET state=?,updated_at=? WHERE program_id=?",
                       (state, now, pid))
            db.execute("INSERT INTO bounty_program_events(program_id,previous_state,new_state,created_at) VALUES(?,?,?,?)",
                       (pid, previous, state, now))
        return self.get_program(pid)

    def list_program_events(self, program_id, limit=100):
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500.")
        pid = str(UUID(program_id))
        with self.connect() as db:
            rows = db.execute(
                "SELECT event_id,program_id,previous_state,new_state,created_at FROM bounty_program_events WHERE program_id=? ORDER BY event_id DESC LIMIT ?",
                (pid, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def index_program_findings(self, program_id, database_path):
        """Index opaque finding fingerprints only; never copy evidence or finding text."""
        pid = str(UUID(program_id))
        path = Path(database_path)
        if not path.is_file():
            return {"indexed": 0, "duplicates": 0}
        source = sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True, timeout=10)
        try:
            rows = source.execute(
                "SELECT finding_id,title,target,severity FROM findings LIMIT 10000"
            ).fetchall()
        finally:
            source.close()
        now = datetime.now(timezone.utc).isoformat()
        indexed = duplicates = 0
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for finding_id, title, target, severity in rows:
                canonical = json.dumps(
                    [str(title).strip().casefold(), str(target).strip().casefold(),
                     str(severity).strip().casefold()],
                    ensure_ascii=False, separators=(",", ":"),
                )
                fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                existing = db.execute(
                    "SELECT 1 FROM cross_program_finding_links WHERE program_id=? AND finding_id=?",
                    (pid, finding_id),
                ).fetchone()
                if existing:
                    continue
                db.execute(
                    """INSERT INTO cross_program_fingerprints
                    (fingerprint,first_seen,last_seen,occurrence_count,program_count)
                    VALUES(?,?,?,1,1)
                    ON CONFLICT(fingerprint) DO UPDATE SET
                    last_seen=excluded.last_seen,
                    occurrence_count=occurrence_count+1""",
                    (fingerprint, now, now),
                )
                db.execute(
                    "INSERT INTO cross_program_finding_links VALUES(?,?,?,?)",
                    (pid, finding_id, fingerprint, now),
                )
                db.execute(
                    """UPDATE cross_program_fingerprints SET program_count=(
                    SELECT COUNT(DISTINCT program_id) FROM cross_program_finding_links
                    WHERE fingerprint=?) WHERE fingerprint=?""",
                    (fingerprint, fingerprint),
                )
                indexed += 1
                if db.execute(
                    "SELECT program_count FROM cross_program_fingerprints WHERE fingerprint=?",
                    (fingerprint,),
                ).fetchone()[0] > 1:
                    duplicates += 1
        return {"indexed": indexed, "cross_program_matches": duplicates}

    def list_cross_program_intelligence(self, limit=100):
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500.")
        with self.connect() as db:
            rows = db.execute(
                """SELECT fingerprint,first_seen,last_seen,occurrence_count,program_count
                FROM cross_program_fingerprints
                WHERE program_count > 1
                ORDER BY program_count DESC,occurrence_count DESC,last_seen DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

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
        if program["state"] not in {"ready", "active"}:
            return {"status":"blocked","program_id":program["program_id"],
                    "reason":"Program is paused or archived; execution is disabled."}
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
        index_summary = self.store.index_program_findings(
            program["program_id"], context.database_path(self.data_root)
        )
        return {"program_id":program["program_id"],"program_name":program["name"],"target":decision.normalized_target,"cross_program_index":index_summary,**self.store.record_run(program["program_id"],result,len(plan),started),"execution":result}
    def run_assessment_pipeline(self, program_id, authorization, payload):
        """Run recon plus explicitly supplied offline modules, then review and draft."""
        program = self.store.get_program(program_id)
        if program is None:
            return {"status": "rejected", "reason": "Unknown program ID."}
        try:
            validate_authorization(authorization)
            if authorization.authorization_id != program["authorization_id"]:
                raise ValueError("Authorization does not match the registered program.")
            assignments = build_assessment_assignments(program["target"], authorization, payload)
        except (TypeError, ValueError) as exc:
            return {"status": "blocked", "program_id": program["program_id"], "reason": str(exc)}
        result = self.run_program(program["program_id"], authorization, assignments)
        if result.get("status") not in {"completed", "partial"}:
            return result
        context = ProgramContext(program["name"], authorization.authorization_id,
                                 program_id=program["program_id"])
        specialist = Orchestrator.for_program(context, self.data_root)
        finding_ids = result.get("finding_ids", [])
        findings = []
        for finding_id in finding_ids[:1000]:
            item = specialist.controller.database.get_finding(finding_id)
            if item is not None:
                findings.append(item)
        verification = specialist.run_scoped(
            "finding-verification", program["target"], authorization, {"findings": findings}
        )
        for finding in findings:
            finding_id = finding["finding_id"]
            finding["cve_associations"] = specialist.controller.database.list_accepted_cve_associations(finding_id)
            finding["provisional_cvss_estimates"] = specialist.controller.database.list_finding_cvss_estimates(finding_id)
        report = generate_assessment_report(program["name"], program["target"], findings)
        specialist.controller.database.add_audit_event(
            "assessment.pipeline_report_generated",
            f"program={program['program_id']}; findings={len(findings)}; "
            f"verification_status={verification.get('status')}; report_bytes={len(report.encode('utf-8'))}",
            datetime.now(timezone.utc).isoformat(),
        )
        result["assessment_pipeline"] = {
            "mode": "offline_artifact_review",
            "modules": [item["agent"] for item in assignments],
            "finding_count": len(findings),
            "verification": verification.get("agent_result", {}),
            "verification_execution_status": verification.get("status"),
            "human_review_required": True,
            "active_testing_performed": False,
            "report_status": "draft",
            "draft_report": report,
        }
        return result

    def _queue_store(self, program_id):
        pid = str(UUID(program_id))
        path = self.data_root / pid / "queue.sqlite3"
        return ProgramQueueStore(path, pid)

    def enqueue_program_job(self, program_id, authorization, assignments):
        program = self.store.get_program(program_id)
        if program is None:
            raise ValueError("Unknown program ID.")
        if program["state"] not in {"ready", "active"}:
            raise ValueError("Paused or archived programs cannot accept queued work.")
        validate_authorization(authorization)
        if authorization.authorization_id != program["authorization_id"]:
            raise ValueError("Authorization does not match the registered program.")
        decision = ScopePolicy().check(program["target"], authorization.in_scope,
                                       authorization.out_of_scope, authorized=True)
        if not decision.allowed:
            raise ValueError("Program target is no longer authorized: " + decision.reason)
        validate_team_plan(assignments)
        return self._queue_store(program["program_id"]).enqueue(
            authorization.authorization_id, decision.normalized_target, assignments
        )

    def process_program_queue(self, program_id, authorization, limit=10, workers=1):
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100.")
        if not isinstance(workers, int) or isinstance(workers, bool) or not 1 <= workers <= 5:
            raise ValueError("workers must be between 1 and 5.")
        program = self.store.get_program(program_id)
        if program is None:
            raise ValueError("Unknown program ID.")
        validate_authorization(authorization)
        if authorization.authorization_id != program["authorization_id"]:
            raise ValueError("Authorization does not match the registered program.")
        decision = ScopePolicy().check(program["target"], authorization.in_scope,
                                       authorization.out_of_scope, authorized=True)
        if not decision.allowed:
            raise ValueError("Program target is no longer authorized: " + decision.reason)
        if program["state"] not in {"ready", "active"}:
            return {"program_id": program["program_id"], "processed": [],
                    "remaining": sum(1 for item in self.list_program_queue(program_id, 500)
                                     if item["state"] == "queued"),
                    "blocked": "Program is paused or archived."}
        queue = self._queue_store(program["program_id"])
        queue.reconcile_expired_leases()

        def process_one(job):
            if job["authorization_id"] != authorization.authorization_id:
                queue.finish(job["job_id"], "blocked", {"reason": "Authorization binding mismatch."},
                             lease_token=job["lease_token"])
                return {"job_id": job["job_id"], "state": "blocked"}
            heartbeat_stop = threading.Event()
            worker_id = job["worker_id"]
            lease_token = job["lease_token"]
            def keep_lease():
                while not heartbeat_stop.wait(30):
                    if not queue.heartbeat(job["job_id"], worker_id, lease_token, 120):
                        return
            heartbeat_thread = threading.Thread(target=keep_lease, daemon=True)
            heartbeat_thread.start()
            try:
                result = self.run_program(program["program_id"], authorization, job["assignments"])
                state = "completed" if result.get("status") == "completed" else (
                    "blocked" if result.get("status") in {"blocked", "rejected"} else "failed"
                )
                summary = {"run_id": result.get("run_id"), "status": result.get("status"),
                           "finding_count": result.get("finding_count", 0),
                           "reason": result.get("reason")}
                finished = queue.finish(job["job_id"], state, summary, lease_token=lease_token)
                if not finished:
                    return {"job_id": job["job_id"], "state": "needs_reconciliation",
                            "reason": "Worker lease was lost before result commit."}
                return {"job_id": job["job_id"], "state": state, "result": summary}
            except Exception as exc:
                queue.finish(job["job_id"], "failed", {"error_type": type(exc).__name__},
                             lease_token=lease_token)
                return {"job_id": job["job_id"], "state": "failed",
                        "error_type": type(exc).__name__}
            finally:
                heartbeat_stop.set()
                heartbeat_thread.join(timeout=2)

        processed = []
        remaining_to_claim = limit
        while remaining_to_claim > 0:
            # Never mark more jobs running than there are active workers. If the
            # process crashes, the reconciliation burden is bounded by workers.
            batch = []
            for _ in range(min(workers, remaining_to_claim)):
                job = queue.claim_next(worker_id=f"bounty-{os.getpid()}-{uuid4()}")
                if job is None:
                    break
                batch.append(job)
            if not batch:
                break
            if workers == 1 or len(batch) == 1:
                batch_results = [process_one(job) for job in batch]
            else:
                with ThreadPoolExecutor(max_workers=min(workers, len(batch))) as pool:
                    batch_results = list(pool.map(process_one, batch))
            processed.extend(batch_results)
            remaining_to_claim -= len(batch)
        return {"program_id": program["program_id"], "processed": processed,
                "remaining": sum(1 for item in queue.list_jobs(500) if item["state"] == "queued")}

    def list_program_queue(self, program_id, limit=100):
        program = self.store.get_program(program_id)
        if program is None:
            raise ValueError("Unknown program ID.")
        path = self.data_root / program["program_id"] / "queue.sqlite3"
        if not path.exists():
            return []
        return self._queue_store(program["program_id"]).list_jobs(limit)

    def reconcile_program_queue(self, program_id, job_id, decision):
        program = self.store.get_program(program_id)
        if program is None:
            raise ValueError("Unknown program ID.")
        queue = self._queue_store(program["program_id"])
        if decision == "inspect":
            if not queue.mark_needs_reconciliation(job_id):
                raise ValueError("Only a running job can be marked for reconciliation.")
            return {"job_id": job_id, "state": "needs_reconciliation"}
        if not queue.resolve_reconciliation(job_id, decision):
            raise ValueError("Job is not awaiting reconciliation.")
        return {"job_id": job_id, "state": "queued" if decision == "requeue" else "abandoned"}

    def cancel_program_queue_job(self, program_id, job_id):
        program = self.store.get_program(program_id)
        if program is None:
            raise ValueError("Unknown program ID.")
        if not self._queue_store(program["program_id"]).cancel_queued(job_id):
            raise ValueError("Only a queued job can be cancelled.")
        return {"job_id": str(UUID(job_id)), "state": "abandoned"}

    def retry_program_queue_job(self, program_id, job_id):
        program = self.store.get_program(program_id)
        if program is None:
            raise ValueError("Unknown program ID.")
        if program["state"] not in {"ready", "active"}:
            raise ValueError("Paused or archived programs cannot accept retried work.")
        if not self._queue_store(program["program_id"]).retry_final(job_id):
            raise ValueError("Only a failed or blocked job can be retried.")
        return {"job_id": str(UUID(job_id)), "state": "queued"}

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
            if existing and existing["state"] not in {"ready", "active"}: raise ValueError("A paused or archived program cannot be included in a run batch.")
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
