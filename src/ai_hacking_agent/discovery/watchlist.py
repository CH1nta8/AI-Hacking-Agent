"""Run a bounded, read-only GitHub ecosystem discovery watchlist."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from ai_hacking_agent.config import database_path, ensure_data_directory
from ai_hacking_agent.discovery.evaluator import evaluate_candidate
from ai_hacking_agent.discovery.github import DiscoveryError, GitHubDiscovery
from ai_hacking_agent.storage.database import Database
from ai_hacking_agent.policy.safe_json import validate_json_structure


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Watchlist configuration contains duplicate JSON object keys.")
        result[key] = value
    return result


def _report_code(value: Any, limit: int = 200) -> str:
    text = " ".join(str(value).split()).replace("`", "'")[:limit]
    return f"`{text}`"


def run_watchlist(path: str, limit_override: int | None = None, report_path: str | None = None) -> dict:
    if report_path is not None and (
            not isinstance(report_path, str) or not report_path.strip() or len(report_path) > 2048):
        raise ValueError("report_path must be non-empty text of at most 2048 characters.")
    try:
        raw_config = Path(path).read_bytes()
        if len(raw_config) > 64_000:
            raise ValueError("Watchlist configuration exceeds 64 KB.")
        config = json.loads(raw_config.decode("utf-8"), object_pairs_hook=_unique_json_object,
                            parse_constant=lambda value: (_ for _ in ()).throw(
                                ValueError("non-finite JSON number")))
        validate_json_structure(config, max_depth=16, max_nodes=5_000)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError(f"Could not read discovery watchlist: {str(exc)[:200]}") from exc
    if not isinstance(config, dict):
        raise ValueError("Watchlist configuration must be a JSON object.")
    unknown_keys = set(config) - {"queries", "limit_per_query", "enrich_limit_per_query", "max_total_enrichments"}
    if unknown_keys:
        raise ValueError("Watchlist configuration contains unsupported keys.")
    queries = config.get("queries")
    if not isinstance(queries, list) or not queries or len(queries) > 20:
        raise ValueError("Watchlist must contain between 1 and 20 queries.")
    if any(not isinstance(q, str) or not q.strip() or len(q) > 200
           or any(ord(char) < 32 or ord(char) == 127 for char in q) for q in queries):
        raise ValueError("Every watchlist query must contain 1 to 200 printable characters.")
    normalized_queries = [query.strip().casefold() for query in queries]
    if len(set(normalized_queries)) != len(normalized_queries):
        raise ValueError("Watchlist queries must be unique.")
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
                                protected = {"name", "url", "stars", "description"}
                                safe_enrichment = {key: value for key, value in enriched.items()
                                                   if key not in protected}
                                candidate.update(safe_enrichment)
                                enrichment_cache[name] = dict(safe_enrichment)
                            summary["enriched"] += 1
                        except (DiscoveryError, ValueError) as exc:
                            failed_enrichment = {"enrichment_status": "failed",
                                                 "enrichment_errors": [str(exc)[:200]]}
                            candidate.update(failed_enrichment)
                            enrichment_cache[name] = dict(failed_enrichment)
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
    if report_path is not None:
        lines = ["# Ecosystem Discovery Report", "",
                 f"- Queries: {summary['queries']}",
                 f"- Repositories discovered: {summary['discovered']}",
                 f"- New candidates: {summary['new']}",
                 f"- Changed candidates: {summary['changed']}",
                 f"- New notifications: {summary['notifications_created']}",
                 f"- Repositories enriched: {summary['enriched']}",
                 f"- Errors: {len(summary['errors'])}", "", "## New candidates"]
        for item in summary["new_candidates"]:
            lines.append(f"- [{item['name']}]({item['url']}) — score {item['score']}/100, risk {item['risk_level']}, license {_report_code(item['license'], 40)}; review required.")
        lines.extend(["", "## Changed candidates"])
        for item in summary["changed_candidates"]:
            lines.append(f"- [{item['name']}]({item['url']}) — score {item['score']}/100, risk {item['risk_level']}, license {_report_code(item['license'], 40)}; re-review required.")
        lines.extend(["", "## Errors"])
        for item in summary["errors"]:
            lines.append(f"- {_report_code(item['query'])}: {_report_code(item['error'])}")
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
