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


def run_watchlist(path: str, limit_override: int | None = None, report_path: str | None = None) -> dict:
    try:
        raw_config = Path(path).read_bytes()
        if len(raw_config) > 64_000:
            raise ValueError("Watchlist configuration exceeds 64 KB.")
        config = json.loads(raw_config.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read discovery watchlist: {exc}") from exc
    queries = config.get("queries") if isinstance(config, dict) else None
    if not isinstance(queries, list) or not queries or len(queries) > 20:
        raise ValueError("Watchlist must contain between 1 and 20 queries.")
    if any(not isinstance(q, str) or not q.strip() or len(q) > 200 for q in queries):
        raise ValueError("Every watchlist query must contain 1 to 200 characters.")
    limit = limit_override if limit_override is not None else config.get("limit_per_query", 10)
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 30:
        raise ValueError("limit_per_query must be between 1 and 30.")

    enrich_limit = config.get("enrich_limit_per_query", 3)
    if not isinstance(enrich_limit, int) or isinstance(enrich_limit, bool) or not 0 <= enrich_limit <= 10:
        raise ValueError("enrich_limit_per_query must be between 0 and 10.")
    max_total_enrichments = config.get("max_total_enrichments", 10)
    if (not isinstance(max_total_enrichments, int) or isinstance(max_total_enrichments, bool)
            or not 0 <= max_total_enrichments <= 20):
        raise ValueError("max_total_enrichments must be between 0 and 20.")
    ensure_data_directory()
    db = Database(database_path())
    client = GitHubDiscovery()
    summary = {"queries": len(queries), "discovered": 0, "new": 0, "changed": 0,
               "notifications_created": 0, "enriched": 0,
               "new_candidates": [], "changed_candidates": [], "errors": []}
    enrichment_cache: dict[str, dict] = {}
    for index, query in enumerate(queries):
        try:
            candidates = client.search(query, limit=limit)
            summary["discovered"] += len(candidates)
            enricher = getattr(client, "enrich_candidate", None)
            if callable(enricher):
                eligible_names = {item.get("name") for item in candidates[:enrich_limit]
                                  if isinstance(item, dict) and isinstance(item.get("name"), str)}
                for candidate in candidates:
                    name = candidate.get("name") if isinstance(candidate, dict) else None
                    if not isinstance(name, str):
                        continue
                    if name in enrichment_cache:
                        candidate.update(enrichment_cache[name])
                    elif name in eligible_names and summary["enriched"] < max_total_enrichments:
                        try:
                            enriched = enricher(candidate)
                            if isinstance(enriched, dict):
                                candidate.update(enriched)
                                enrichment_cache[name] = dict(enriched)
                            summary["enriched"] += 1
                        except (DiscoveryError, ValueError) as exc:
                            candidate["enrichment_status"] = "failed"
                            candidate["enrichment_errors"] = [str(exc)[:200]]
                            summary["enriched"] += 1
            for candidate in candidates:
                evaluation = evaluate_candidate(candidate)
                result = db.save_discovery_candidate(candidate, evaluation)
                summary["new"] += int(result["new"])
                summary["changed"] += int(result["changed"])
                summary["notifications_created"] += int(result.get("notification_id") is not None)
                item = {"name": candidate["name"], "url": candidate["url"],
                        "license": candidate.get("license", "unknown"),
                        "score": evaluation["score"], "risk_level": evaluation["risk_level"],
                        "risk_flags": evaluation["risk_flags"],
                        "review_status": "pending" if result["new"] or result["changed"] else "unchanged",
                        "notification_id": result.get("notification_id"),
                        "query": query}
                if result["new"]:
                    summary["new_candidates"].append(item)
                elif result["changed"]:
                    summary["changed_candidates"].append(item)
        except (DiscoveryError, ValueError) as exc:
            summary["errors"].append({"query": query, "error": str(exc)})
        if index + 1 < len(queries):
            time.sleep(2)
    if report_path:
        lines = ["# Ecosystem Discovery Report", "",
                 f"- Queries: {summary['queries']}",
                 f"- Repositories discovered: {summary['discovered']}",
                 f"- New candidates: {summary['new']}",
                 f"- Changed candidates: {summary['changed']}",
                 f"- New notifications: {summary['notifications_created']}",
                 f"- Repositories enriched: {summary['enriched']}",
                 f"- Errors: {len(summary['errors'])}", "", "## New candidates"]
        for item in summary["new_candidates"]:
            lines.append(f"- [{item['name']}]({item['url']}) — score {item['score']}/100, risk {item['risk_level']}, license {item['license']}; review required.")
        lines.extend(["", "## Changed candidates"])
        for item in summary["changed_candidates"]:
            lines.append(f"- [{item['name']}]({item['url']}) — score {item['score']}/100, risk {item['risk_level']}, license {item['license']}; re-review required.")
        lines.extend(["", "## Errors"])
        for item in summary["errors"]:
            lines.append(f"- {item['query']}: {item['error']}")
        Path(report_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
        summary["report_path"] = report_path
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--watchlist", default="config/discovery_watchlist.json")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--report", default="discovery-report.md")
    args = parser.parse_args()
    try:
        result = run_watchlist(args.watchlist, args.limit, args.report)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
