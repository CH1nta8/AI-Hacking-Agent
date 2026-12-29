from ai_hacking_agent.core.orchestrator import Orchestrator
from ai_hacking_agent.core.program import ProgramContext

def test_programs_use_separate_databases(tmp_path):
    a = Orchestrator.for_program(ProgramContext("Program A", "auth-a"), tmp_path)
    b = Orchestrator.for_program(ProgramContext("Program B", "auth-b"), tmp_path)
    assert a.controller.database.path != b.controller.database.path
    a.controller.database.add_finding("A issue", "a.example", "low", "A", [], "a-key")
    assert len(a.controller.database.list_findings()) == 1
    assert b.controller.database.list_findings() == []

def test_program_id_must_be_uuid():
    try: ProgramContext("Program", "auth", program_id="../../unsafe")
    except ValueError: pass
    else: raise AssertionError("unsafe program id should be rejected")
