from datetime import datetime,timedelta,timezone
from uuid import uuid4
import pytest
from ai_hacking_agent.core.bug_bounty import BugBountyController,BugBountyStore
from ai_hacking_agent.models import AuthorizationRecord

def auth(target="example.com",auth_id=None):
    now=datetime.now(timezone.utc)
    return AuthorizationRecord("Test Org","Program Owner","authorization-proof",[target],[],(now-timedelta(minutes=1)).isoformat(),(now+timedelta(hours=1)).isoformat(),authorization_id=auth_id or str(uuid4()))
def plan(target="example.com"):
    return [{"id":"inventory","agent":"passive-recon","task":{"assets":[target]}}]
def setup(tmp_path):
    store=BugBountyStore(tmp_path/"master.sqlite3")
    return BugBountyController(store,tmp_path/"program-data"),store

def test_registration_rejects_out_of_scope(tmp_path):
    engine,store=setup(tmp_path)
    with pytest.raises(ValueError,match="not authorized"): store.register("Bad","outside.test",auth())
    assert store.list_programs()==[]
def test_register_and_run_persists_isolated_program(tmp_path):
    engine,store=setup(tmp_path); authorization=auth()
    program=store.register("Example bounty","example.com",authorization)
    result=engine.run_program(program["program_id"],authorization,plan())
    assert result["status"]=="completed"
    assert store.list_runs(program["program_id"])[0]["assignment_count"]==1
    assert (tmp_path/"program-data"/program["program_id"]/"agent.sqlite3").exists()
def test_wrong_authorization_is_blocked(tmp_path):
    engine,store=setup(tmp_path); program=store.register("Example","example.com",auth())
    result=engine.run_program(program["program_id"],auth(),plan())
    assert result["status"]=="blocked" and "does not match" in result["reason"]
    assert store.list_runs()==[]
def test_parallel_programs_use_isolated_databases_and_stable_order(tmp_path):
    engine,store=setup(tmp_path); a,b=auth(),auth("other.example"); ids=[str(uuid4()),str(uuid4())]
    jobs=[{"program_id":ids[0],"program_name":"A","target":"example.com","authorization":a,"assignments":plan()},
          {"program_id":ids[1],"program_name":"B","target":"other.example","authorization":b,"assignments":plan("other.example")}]
    result=engine.run_parallel(jobs,2)
    assert [x["status"] for x in result]==["completed","completed"] and len(store.list_runs())==2
    assert all((tmp_path/"program-data"/pid/"agent.sqlite3").exists() for pid in ids)
def test_batch_prevalidation_prevents_partial_registration(tmp_path):
    engine,store=setup(tmp_path); a=auth()
    jobs=[{"program_id":str(uuid4()),"program_name":"Good","target":"example.com","authorization":a,"assignments":plan()},
          {"program_id":str(uuid4()),"program_name":"Bad","target":"outside.test","authorization":a,"assignments":plan()}]
    with pytest.raises(ValueError): engine.run_parallel(jobs)
    assert store.list_programs()==[]
def test_parallel_rejects_duplicate_ids(tmp_path):
    engine,store=setup(tmp_path); a=auth(); pid=str(uuid4())
    job={"program_id":pid,"program_name":"One","target":"example.com","authorization":a,"assignments":plan()}
    with pytest.raises(ValueError,match="Duplicate"): engine.run_parallel([job,job])

def test_run_history_can_list_global_and_program_scoped(tmp_path):
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("History", "example.com", authorization)
    result = engine.run_program(program["program_id"], authorization, plan())
    assert store.list_runs(program["program_id"])[0]["run_id"] == result["run_id"]
    assert store.list_runs()[0]["program_id"] == program["program_id"]

def test_cross_program_index_deduplicates_without_exposing_finding_content(tmp_path):
    from ai_hacking_agent.storage.database import Database
    engine, store = setup(tmp_path)
    authorization_a, authorization_b = auth(), auth()
    program_a = store.register("A", "example.com", authorization_a)
    program_b = store.register("B", "example.com", authorization_b)
    for program in (program_a, program_b):
        db_path = tmp_path / "program-data" / program["program_id"] / "agent.sqlite3"
        db_path.parent.mkdir(parents=True)
        db = Database(db_path)
        db.add_finding("Reflected input", "example.com", "medium",
                       "Sensitive private description", [], "unique-" + program["program_id"])
        indexed = store.index_program_findings(program["program_id"], db_path)
        assert indexed["indexed"] == 1
    intelligence = store.list_cross_program_intelligence()
    assert len(intelligence) == 1
    assert intelligence[0]["program_count"] == 2
    assert "Reflected input" not in str(intelligence)
    assert "Sensitive private description" not in str(intelligence)

def test_cross_program_index_is_idempotent(tmp_path):
    from ai_hacking_agent.storage.database import Database
    engine, store = setup(tmp_path)
    authorization = auth()
    program = store.register("Idempotent", "example.com", authorization)
    db_path = tmp_path / "program-data" / program["program_id"] / "agent.sqlite3"
    db_path.parent.mkdir(parents=True)
    db = Database(db_path)
    db.add_finding("Issue", "example.com", "low", "Description", [], "stable")
    assert store.index_program_findings(program["program_id"], db_path)["indexed"] == 1
    assert store.index_program_findings(program["program_id"], db_path)["indexed"] == 0
