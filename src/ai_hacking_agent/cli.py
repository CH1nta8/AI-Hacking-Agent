"""Command-line entry point."""
import argparse
import json
from ai_hacking_agent.core.controller import MasterController

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-hacking-agent",
        description="Authorization-first security assessment assistant",
    )
    parser.add_argument("--version", action="version", version="ai-hacking-agent 0.1.0")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("status", help="Show the current foundation status")
    scope = sub.add_parser("check-scope", help="Check a hostname against an authorized scope")
    scope.add_argument("--target", required=True)
    scope.add_argument("--in-scope", nargs="*", default=[])
    scope.add_argument("--out-of-scope", nargs="*", default=[])
    scope.add_argument("--authorized", action="store_true")
    return parser

def main() -> None:
    args = build_parser().parse_args()
    controller = MasterController()
    if args.command in (None, "status"):
        print(json.dumps(controller.status(), indent=2))
    elif args.command == "check-scope":
        result = controller.scope_policy.check(
            target=args.target, in_scope=args.in_scope,
            out_of_scope=args.out_of_scope, authorized=args.authorized,
        )
        print(json.dumps(result.to_dict(), indent=2))
