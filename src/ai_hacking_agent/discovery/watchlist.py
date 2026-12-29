"""Run a bounded, read-only GitHub ecosystem discovery watchlist."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from ai_hacking_agent.config import database_path, ensure_data_directory
from ai_hacking_agent.discovery.evaluator import evaluate_candidate
from ai_hacking_agent.discovery.github import DiscoveryError, GitHubDiscovery
from ai_hacking_agent.storage.database import Database


def run_watchlist(path: str, limit_override: int | None = None) -> dict:
    try:
        config = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read discovery watchlist: {exc}") from exc
    queries = config.get("queries") if isinstance(config, dict) else None
    if not isinstance(queries, list) or not queries or len(queries) > 20:
        raise ValueError("Watchlist must contain between 1 and 20 queries.")
    if any(not isinstance(q, str) or not q.strip() or len(q) > 200 for q in queries):
        raise ValueError("Every watchlist query must contain 1 to 200 characters.")
    limit = limit_override if limit_override is not None else config.get("limit_per_query", 10)
    if not isinstance(limit, int) or not 1 <= limit <= 30:
        raise ValueError("limit_per_query must be between 1 and 30.")

    ensure_data_directory()
    db = Database(database_path())
    client = GitHubDiscovery()
    summary = {"queries": len(queries), "discovered": 0, "new": 0, "changed": 0, "errors": []}
    for index, query in enumerate(queries):
        try:
            candidates = client.search(query, limit=limit)
            summary["discovered"] += len(candidates)
            for candidate in candidates:
                evaluation = evaluate_candidate(candidate)
                result = db.save_discovery_candidate(candidate, evaluation)
                summary["new"] += int(result["new"])
                summary["changed"] += int(result["changed"])
        except (DiscoveryError, ValueError) as exc:
            summary["errors"].append({"query": query, "error": str(exc)})
        if index + 1 < len(queries):
            time.sleep(2)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--watchlist", default="config/discovery_watchlist.json")
    parser.add_argument("--limit", type=int)
    args = parser.parse_args()
    try:
        result = run_watchlist(args.watchlist, args.limit)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
