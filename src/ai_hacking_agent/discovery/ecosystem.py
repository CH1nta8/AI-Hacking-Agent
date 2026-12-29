"""Category-aware, read-only open-source security ecosystem discovery."""
from __future__ import annotations

from typing import Any

from ai_hacking_agent.discovery.evaluator import evaluate_candidate
from ai_hacking_agent.discovery.github import DiscoveryError, GitHubDiscovery

ECOSYSTEM_CATEGORIES = {
    "agents": ["AI security agent framework", "autonomous AI agent security tooling"],
    "models": ["open source code security language model", "local LLM security analysis"],
    "mcp": ["MCP server cybersecurity tools", "Model Context Protocol security"],
    "kali-tools": ["Kali Linux security tools", "open source penetration testing utility"],
    "vulnerability-research": ["vulnerability research tooling", "security advisory analysis tool"],
    "techniques": ["attack surface management methodology", "security testing methodology"],
    "frameworks": ["application security testing framework", "red team automation framework"],
    "datasets": ["cybersecurity benchmark dataset", "vulnerability detection dataset"],
    "advisories": ["CVE security advisory automation", "vulnerability intelligence feed"],
    "industry-releases": ["cybersecurity tool release notes", "AI security project releases"],
}


def discover_ecosystem(categories: list[str] | None = None, *, limit: int = 5,
                       client: GitHubDiscovery | None = None, enrich_limit: int = 5) -> dict[str, Any]:
    """Search selected categories, deduplicate repositories and score metadata only."""
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 10:
        raise ValueError("limit must be between 1 and 10 per category.")
    if not isinstance(enrich_limit, int) or isinstance(enrich_limit, bool) or not 0 <= enrich_limit <= 20:
        raise ValueError("enrich_limit must be between 0 and 20.")
    selected = list(ECOSYSTEM_CATEGORIES) if categories is None else categories
    if not isinstance(selected, list) or not selected or len(selected) > len(ECOSYSTEM_CATEGORIES):
        raise ValueError("Select between 1 and 10 ecosystem categories.")
    if any(not isinstance(item, str) or item not in ECOSYSTEM_CATEGORIES for item in selected):
        raise ValueError("Unknown ecosystem category.")
    selected = list(dict.fromkeys(selected))
    source = client or GitHubDiscovery()
    by_name: dict[str, dict[str, Any]] = {}
    errors = []
    for category in selected:
        for query in ECOSYSTEM_CATEGORIES[category]:
            try:
                searched = source.search(query, limit=limit)
                if not isinstance(searched, list):
                    raise DiscoveryError("GitHub discovery client returned an invalid result list.")
                for candidate in searched:
                    if not isinstance(candidate, dict):
                        continue
                    name = candidate.get("name")
                    if not isinstance(name, str) or not name:
                        continue
                    existing = by_name.get(name)
                    try:
                        candidate_stars = max(0, int(candidate.get("stars") or 0))
                    except (TypeError, ValueError, OverflowError):
                        candidate_stars = 0
                    if existing is None:
                        enriched = dict(candidate)
                        enriched["ecosystem_categories"] = [category]
                        by_name[name] = enriched
                    else:
                        seen_categories = list(existing.get("ecosystem_categories", []))
                        if category not in seen_categories:
                            seen_categories.append(category)
                        try:
                            existing_stars = max(0, int(existing.get("stars") or 0))
                        except (TypeError, ValueError, OverflowError):
                            existing_stars = 0
                        if candidate_stars > existing_stars:
                            enriched = dict(candidate)
                            enriched["ecosystem_categories"] = seen_categories
                            by_name[name] = enriched
                        else:
                            existing["ecosystem_categories"] = seen_categories
            except (DiscoveryError, ValueError) as exc:
                errors.append({"category": category, "query": query, "error": str(exc)})
    results = list(by_name.values())
    results.sort(key=lambda item: (item.get("stars", 0), item.get("last_pushed") or ""), reverse=True)
    enricher = getattr(source, "enrich_candidate", None)
    if callable(enricher) and enrich_limit:
        for candidate in results[:enrich_limit]:
            try:
                enriched = enricher(candidate)
                if isinstance(enriched, dict):
                    protected = {"name", "url", "stars", "description", "ecosystem_categories"}
                    candidate.update({key: value for key, value in enriched.items() if key not in protected})
            except (DiscoveryError, ValueError) as exc:
                candidate["enrichment_status"] = "failed"
                candidate["enrichment_errors"] = [str(exc)]
    for candidate in results:
        candidate["evaluation"] = evaluate_candidate(candidate)
    results.sort(key=lambda item: (item["evaluation"]["score"], item.get("stars", 0)), reverse=True)
    return {
        "categories": selected,
        "repositories": len(results),
        "results": results,
        "errors": errors,
        "metadata_only": True,
        "auto_clone": False,
        "auto_install": False,
        "auto_execute": False,
        "enriched_repositories": sum(item.get("enrichment_status") in {"complete", "partial"} for item in results),
        "enrichment_enabled": callable(enricher) and enrich_limit > 0,
        "note": "Discovery metadata and heuristic triage only. Review source, dependencies, license and security before integration.",
    }
