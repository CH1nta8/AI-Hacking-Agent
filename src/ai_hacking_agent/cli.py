"""Command-line interface."""
import argparse
import json
from pathlib import Path

from ai_hacking_agent import __version__
from ai_hacking_agent.config import database_path, ensure_data_directory
from ai_hacking_agent.core.controller import MasterController
from ai_hacking_agent.core.orchestrator import Orchestrator
from ai_hacking_agent.models import AuthorizationRecord
from ai_hacking_agent.reporting.markdown import render_report


def _read_json(path: str):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Could not read JSON file {path}: {exc}") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-hacking-agent",
        description="Authorization-first security assessment assistant",
    )
    parser.add_argument("--version", action="version", version=f"ai-hacking-agent {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("status", help="Show implementation status and registered agents")

    scope = sub.add_parser(
        "check-scope", help="Basic scope-policy diagnostic (not an authorization record)"
    )
    scope.add_argument("--target", required=True)
    scope.add_argument("--in-scope", nargs="*", default=[])
    scope.add_argument("--out-of-scope", nargs="*", default=[])
    scope.add_argument("--authorized", action="store_true")

    code = sub.add_parser("review-code", help="Run local heuristic checks on a source file")
    code.add_argument("path")

    api = sub.add_parser("review-api", help="Review a local parsed OpenAPI JSON document")
    api.add_argument("input_json")

    inventory = sub.add_parser("inventory", help="Normalize a local JSON asset inventory")
    inventory.add_argument("input_json")

    run = sub.add_parser("run", help="Run an offline specialist under a JSON authorization record")
    run.add_argument("--authorization", required=True)
    run.add_argument("--target", required=True)
    run.add_argument("--agent", required=True)
    run.add_argument("--task", required=True, help="Path to a JSON task object")

    report = sub.add_parser("report", help="Create a Markdown report from a JSON findings file")
    report.add_argument("input_json")
    report.add_argument("--output", default="security-report.md")
    report.add_argument("--program", default="Unspecified")

    findings = sub.add_parser("findings", help="List or update locally stored findings")
    finding_sub = findings.add_subparsers(dest="findings_command", required=True)
    list_cmd = finding_sub.add_parser("list", help="List findings")
    list_cmd.add_argument("--status")
    update_cmd = finding_sub.add_parser("update", help="Update a finding's workflow status")
    update_cmd.add_argument("finding_id")
    update_cmd.add_argument("--status", required=True, choices=[
        "new", "triaged", "confirmed", "false-positive", "accepted", "submitted", "closed"
    ])
    return parser


def main() -> None:
    args = build_parser().parse_args()
    ensure_data_directory()
    controller = MasterController(database_path())
    orchestrator = Orchestrator(controller)

    if args.command in (None, "status"):
        data = controller.status()
        data["agents"] = orchestrator.list_agents()
        print(json.dumps(data, indent=2))
    elif args.command == "check-scope":
        result = controller.scope_policy.check(
            args.target, args.in_scope, args.out_of_scope, args.authorized
        )
        print(json.dumps(result.to_dict(), indent=2))
    elif args.command == "review-code":
        print(json.dumps(
            orchestrator.registry.run("code-review", {"path": args.path}), indent=2
        ))
    elif args.command == "review-api":
        spec = _read_json(args.input_json)
        print(json.dumps(orchestrator.registry.run("api-review", {"spec": spec}), indent=2))
    elif args.command == "inventory":
        assets = _read_json(args.input_json)
        print(json.dumps(
            orchestrator.registry.run("passive-recon", {"assets": assets}), indent=2
        ))
    elif args.command == "run":
        auth_data = _read_json(args.authorization)
        task = _read_json(args.task)
        if not isinstance(auth_data, dict) or not isinstance(task, dict):
            raise SystemExit("Authorization and task JSON files must contain objects.")
        try:
            authorization = AuthorizationRecord(**auth_data)
        except TypeError as exc:
            raise SystemExit(f"Invalid authorization fields: {exc}") from exc
        print(json.dumps(
            orchestrator.run_scoped(args.agent, args.target, authorization, task), indent=2
        ))
    elif args.command == "report":
        findings_data = _read_json(args.input_json)
        if not isinstance(findings_data, list) or not all(
            isinstance(item, dict) for item in findings_data
        ):
            raise SystemExit("Input JSON must be a list of finding objects.")
        Path(args.output).write_text(
            render_report("Security Assessment Report", args.program, findings_data),
            encoding="utf-8",
        )
        print(f"Report written to {args.output}")
    elif args.command == "findings" and args.findings_command == "list":
        print(json.dumps(controller.database.list_findings(args.status), indent=2))
    elif args.command == "findings" and args.findings_command == "update":
        if not controller.database.update_finding_status(args.finding_id, args.status):
            raise SystemExit("Finding ID not found.")
        print(json.dumps(controller.database.get_finding(args.finding_id), indent=2))
