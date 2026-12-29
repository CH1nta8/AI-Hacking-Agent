"""Command-line interface."""
import argparse
import json
from pathlib import Path
from ai_hacking_agent.config import database_path, ensure_data_directory
from ai_hacking_agent.core.controller import MasterController
from ai_hacking_agent.core.orchestrator import Orchestrator
from ai_hacking_agent.reporting.markdown import render_report

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ai-hacking-agent",
        description="Authorization-first security assessment assistant")
    parser.add_argument("--version", action="version", version="ai-hacking-agent 0.2.0")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("status", help="Show implementation status and registered agents")
    scope = sub.add_parser("check-scope", help="Basic scope-policy diagnostic (not an authorization record)")
    scope.add_argument("--target", required=True)
    scope.add_argument("--in-scope", nargs="*", default=[])
    scope.add_argument("--out-of-scope", nargs="*", default=[])
    scope.add_argument("--authorized", action="store_true")
    code = sub.add_parser("review-code", help="Run local heuristic checks on a source file")
    code.add_argument("path")
    report = sub.add_parser("report", help="Create a Markdown report from a JSON findings file")
    report.add_argument("input_json")
    report.add_argument("--output", default="security-report.md")
    report.add_argument("--program", default="Unspecified")
    return parser

def main() -> None:
    args = build_parser().parse_args()
    ensure_data_directory()
    controller = MasterController(database_path())
    if args.command in (None, "status"):
        data = controller.status()
        data["agents"] = Orchestrator(controller).list_agents()
        print(json.dumps(data, indent=2))
    elif args.command == "check-scope":
        result = controller.scope_policy.check(args.target, args.in_scope, args.out_of_scope, args.authorized)
        print(json.dumps(result.to_dict(), indent=2))
    elif args.command == "review-code":
        result = Orchestrator(controller).registry.run("code-review", {"path": args.path})
        print(json.dumps(result, indent=2))
    elif args.command == "report":
        findings = json.loads(Path(args.input_json).read_text(encoding="utf-8"))
        if not isinstance(findings, list):
            raise SystemExit("Input JSON must be a list of finding objects.")
        Path(args.output).write_text(render_report("Security Assessment Report", args.program, findings), encoding="utf-8")
        print(f"Report written to {args.output}")
