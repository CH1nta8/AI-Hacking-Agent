"""Bounded parallel execution across isolated bug-bounty program databases."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from ai_hacking_agent.core.orchestrator import Orchestrator
from ai_hacking_agent.core.program import ProgramContext
from ai_hacking_agent.models import AuthorizationRecord


def run_parallel_programs(jobs: list[dict[str, Any]], data_root: str | Path,
                          max_workers: int = 3) -> list[dict[str, Any]]:
    if not isinstance(jobs, list) or not jobs or len(jobs) > 20:
        raise ValueError("Provide 1 to 20 program jobs.")
    if not isinstance(max_workers, int) or isinstance(max_workers, bool) or not 1 <= max_workers <= 5:
        raise ValueError("max_workers must be between 1 and 5.")
    seen, prepared = set(), []
    for job in jobs:
        if not isinstance(job, dict) or not isinstance(job.get("program_id"), str):
            raise ValueError("Every job needs a valid unique program_id.")
        auth = job.get("authorization")
        if not isinstance(auth, AuthorizationRecord):
            raise ValueError("Every job requires an AuthorizationRecord.")
        auth_id = job.get("authorization_id", auth.authorization_id)
        if auth_id != auth.authorization_id:
            raise ValueError("Program authorization_id must match its AuthorizationRecord.")
        if not isinstance(job.get("target"), str) or not isinstance(job.get("agent"), str) or not isinstance(job.get("task"), dict):
            raise ValueError("Every job requires target, agent and task.")
        context = ProgramContext(job.get("program_name", job["program_id"]), auth_id,
                                 program_id=job["program_id"])
        if context.program_id in seen:
            raise ValueError("Every job needs a unique canonical program UUID.")
        seen.add(context.program_id)
        prepared.append((job, context, auth))

    def execute(item):
        job, context, auth = item
        engine = Orchestrator.for_program(context, data_root)
        result = engine.run_scoped(job["agent"], job["target"], auth, job["task"])
        return {"program_id": context.program_id, "program_name": context.name,
                "status": result.get("status", "error"), "result": result}

    output = []
    with ThreadPoolExecutor(max_workers=min(max_workers, len(prepared))) as pool:
        futures = {pool.submit(execute, item): item[1].program_id for item in prepared}
        for future in as_completed(futures):
            try:
                output.append(future.result())
            except Exception as exc:
                output.append({"program_id": futures[future], "status": "error",
                               "error": "Program execution failed.", "error_type": type(exc).__name__})
    order = {context.program_id: index for index, (_, context, _) in enumerate(prepared)}
    return sorted(output, key=lambda item: order[item["program_id"]])
