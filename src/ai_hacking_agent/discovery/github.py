"""Read-only GitHub discovery and bounded repository intelligence enrichment."""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from ai_hacking_agent.policy.safe_json import validate_json_structure
from typing import Any


class DiscoveryError(RuntimeError):
    pass


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("GitHub API response contains duplicate JSON object keys.")
        result[key] = value
    return result


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHubDiscovery:
    API = "https://api.github.com"
    SEARCH = API + "/search/repositories"
    MAX_RESPONSE_BYTES = 2_000_000

    def __init__(self, timeout: int = 15) -> None:
        if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout < 1 or timeout > 60:
            raise ValueError("Discovery timeout must be between 1 and 60 seconds.")
        self.timeout = timeout

    @staticmethod
    def _open_request(request: Request, timeout: int):
        return build_opener(ProxyHandler({}), _RejectRedirects()).open(request, timeout=timeout)

    def _request_json(self, url: str, *, allow_not_found: bool = False) -> Any:
        try:
            parsed = urlparse(url)
            port = parsed.port
        except ValueError:
            raise DiscoveryError("GitHub API URL contains an invalid URL or port.") from None
        if (parsed.scheme != "https" or parsed.hostname != "api.github.com"
                or parsed.username or parsed.password or parsed.fragment or port not in {None, 443}):
            raise DiscoveryError("GitHub API URL failed its host and scheme allowlist.")
        allowed_repo_path = re.fullmatch(
            r"/repos/[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}"
            r"(?:/(?:releases/latest|community/profile|security/advisories|dependency-graph/sbom))?",
            parsed.path,
        )
        if len(url) > 2048 or not (parsed.path == "/search/repositories" or allowed_repo_path):
            raise DiscoveryError("GitHub discovery endpoint is not in the approved read-only API set.")
        try:
            query_params = (parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
                            if parsed.query else {})
        except ValueError:
            raise DiscoveryError("GitHub discovery URL query is invalid.") from None
        allowed_query_keys = ({"q", "sort", "order", "per_page"}
                              if parsed.path == "/search/repositories"
                              else {"per_page"} if parsed.path.endswith("/security/advisories")
                              else set())
        if any(key not in allowed_query_keys or len(values) != 1
               for key, values in query_params.items()):
            raise DiscoveryError("GitHub discovery URL contains unsupported query parameters.")
        if "per_page" in query_params:
            per_page = query_params["per_page"][0]
            if not per_page.isdigit() or not 1 <= int(per_page) <= 100:
                raise DiscoveryError("GitHub discovery per_page value is outside its safe range.")
        if parsed.path == "/search/repositories":
            if (not 1 <= len(query_params.get("q", [""])[0]) <= 500
                    or query_params.get("sort", ["updated"])[0] not in {"updated", "stars", "forks"}
                    or query_params.get("order", ["desc"])[0] not in {"asc", "desc"}):
                raise DiscoveryError("GitHub repository search parameters are invalid.")
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "AI-Hacking-Agent-Discovery",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        token = os.getenv("GITHUB_TOKEN", "").strip()
        if token:
            if len(token) > 500 or any(ord(char) < 32 or ord(char) == 127 for char in token):
                raise DiscoveryError("GITHUB_TOKEN contains invalid characters or exceeds its size limit.")
            headers["Authorization"] = f"Bearer {token}"
        request = Request(url, headers=headers)
        try:
            with self._open_request(request, timeout=self.timeout) as response:
                if response.status != 200:
                    raise DiscoveryError(f"GitHub API returned HTTP {response.status}.")
                raw = response.read(self.MAX_RESPONSE_BYTES + 1)
            if len(raw) > self.MAX_RESPONSE_BYTES:
                raise DiscoveryError("GitHub API response exceeded 2 MB.")
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json_object,
                              parse_constant=lambda value: (_ for _ in ()).throw(
                                  ValueError("non-finite JSON number")))
            validate_json_structure(data, max_depth=32, max_nodes=250_000)
            return data
        except HTTPError as exc:
            if exc.code == 404 and allow_not_found:
                return None
            if exc.code in {403, 429}:
                raise DiscoveryError("GitHub API rate limit or permission restriction; retry later or configure GITHUB_TOKEN.") from None
            raise DiscoveryError(f"GitHub API returned HTTP {exc.code}.") from None
        except (URLError, TimeoutError, OSError):
            raise DiscoveryError("GitHub API could not be reached.") from None
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
            raise DiscoveryError("GitHub returned invalid JSON.") from None

    def search(self, query: str, limit: int = 10) -> list[dict[str, Any]]:
        if not isinstance(query, str) or not query.strip() or len(query) > 200:
            raise ValueError("Provide a search query of 1 to 200 characters.")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 30:
            raise ValueError("Discovery limit must be between 1 and 30.")
        params = urlencode({"q": query.strip(), "sort": "updated", "order": "desc", "per_page": limit})
        data = self._request_json(f"{self.SEARCH}?{params}")
        if not isinstance(data, dict) or not isinstance(data.get("items", []), list):
            raise DiscoveryError("GitHub repository search returned an unexpected response.")
        items = data.get("items", [])
        results = []
        for item in items[:limit]:
            if not isinstance(item, dict):
                continue
            full_name, html_url = item.get("full_name"), item.get("html_url")
            if (not isinstance(full_name, str)
                    or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", full_name)
                    or html_url != f"https://github.com/{full_name}"):
                continue
            license_data = item.get("license")
            stars_value = item.get("stargazers_count")
            stars = stars_value if isinstance(stars_value, int) and not isinstance(stars_value, bool) else 0
            description = item.get("description")
            topics = item.get("topics")
            results.append({
                "name": full_name,
                "url": html_url,
                "description": description[:500] if isinstance(description, str) else "",
                "stars": max(0, stars),
                "language": item.get("language") if isinstance(item.get("language"), str) else None,
                "license": license_data.get("spdx_id") if isinstance(license_data, dict)
                           and isinstance(license_data.get("spdx_id"), str) else "unknown",
                "last_pushed": item.get("pushed_at") if isinstance(item.get("pushed_at"), str) else None,
                "archived": item.get("archived") if isinstance(item.get("archived"), bool) else None,
                "topics": [topic[:100] for topic in topics[:20]
                           if isinstance(topic, str)] if isinstance(topics, list) else [],
                "review_required": True,
                "auto_install": False,
                "discovered_at": datetime.now(timezone.utc).isoformat(),
            })
        return results

    def enrich_candidate(self, candidate: dict[str, Any]) -> dict[str, Any]:
        """Add bounded repository, release, community and security-intelligence signals."""
        if not isinstance(candidate, dict):
            raise ValueError("Candidate must be an object.")
        name = candidate.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", name):
            raise ValueError("Candidate repository name must use owner/repository form.")
        base = f"{self.API}/repos/{name}"
        enriched = dict(candidate)
        errors: list[str] = []

        def safe_int(value: Any) -> int:
            try:
                return max(0, int(value or 0))
            except (TypeError, ValueError):
                return 0

        def optional(path: str, label: str) -> Any:
            try:
                return self._request_json(base + path, allow_not_found=True)
            except DiscoveryError as exc:
                errors.append(f"{label} unavailable: {str(exc)[:180]}")
                return None

        repo = self._request_json(base, allow_not_found=True)
        if not isinstance(repo, dict):
            enriched["enrichment_status"] = "repository_unavailable"
            enriched["enrichment_errors"] = ["Repository metadata endpoint was unavailable."]
            return enriched
        license_data = repo.get("license") or {}
        enriched.update({
            "license": license_data.get("spdx_id", "unknown") if isinstance(license_data, dict) else "unknown",
            "archived": bool(repo.get("archived", False)),
            "last_pushed": repo.get("pushed_at"),
            "created_at": repo.get("created_at"),
            "updated_at": repo.get("updated_at"),
            "default_branch": repo.get("default_branch"),
            "forks": safe_int(repo.get("forks_count")),
            "open_issues": safe_int(repo.get("open_issues_count")),
            "repo_size_kb": safe_int(repo.get("size")),
            "has_issues": bool(repo.get("has_issues", False)),
            "topics": repo.get("topics", [])[:30] if isinstance(repo.get("topics"), list) else enriched.get("topics", []),
        })
        release = optional("/releases/latest", "Latest release")
        enriched["latest_release"] = release.get("tag_name") if isinstance(release, dict) else None
        enriched["latest_release_published_at"] = release.get("published_at") if isinstance(release, dict) else None
        enriched["latest_release_prerelease"] = bool(release.get("prerelease", False)) if isinstance(release, dict) else False
        community = optional("/community/profile", "Community profile")
        if isinstance(community, dict):
            files = community.get("files") if isinstance(community.get("files"), dict) else {}
            enriched["community_health"] = community.get("health_percentage")
            enriched["has_readme"] = bool(files.get("readme"))
            enriched["has_contributing_guide"] = bool(files.get("contributing"))
            enriched["has_security_policy"] = bool(files.get("security"))
            enriched["has_code_of_conduct"] = bool(files.get("code_of_conduct"))
        else:
            enriched["community_health"] = None
            enriched["has_readme"] = None
            enriched["has_contributing_guide"] = None
            enriched["has_security_policy"] = None
            enriched["has_code_of_conduct"] = None
            if not any(error.startswith("Community profile") for error in errors):
                errors.append("Community profile unavailable.")
        advisories = optional("/security/advisories?per_page=100", "Security advisories")
        if isinstance(advisories, list):
            enriched["security_advisory_status"] = "available"
            enriched["security_advisory_count"] = len(advisories)
            enriched["security_advisory_truncated"] = len(advisories) >= 100
            if len(advisories) >= 100:
                errors.append("Security advisory inventory reached the 100-record page limit; count is a lower bound.")
        else:
            enriched["security_advisory_status"] = "unavailable"
            enriched["security_advisory_count"] = None
            enriched["security_advisory_truncated"] = False
            if not any(error.startswith("Security advisories") for error in errors):
                errors.append("Security-advisory inventory unavailable or not permitted.")
        sbom = optional("/dependency-graph/sbom", "Dependency SBOM")
        packages = sbom.get("sbom", {}).get("packages", []) if isinstance(sbom, dict) and isinstance(sbom.get("sbom"), dict) else None
        if isinstance(packages, list):
            enriched["sbom_available"] = True
            enriched["dependency_count"] = max(0, len(packages) - 1)
            enriched["dependency_audit_status"] = "not_scanned"
        else:
            enriched["sbom_available"] = False
            enriched["dependency_count"] = None
            enriched["dependency_audit_status"] = "unavailable"
            if not any(error.startswith("Dependency SBOM") for error in errors):
                errors.append("Dependency SBOM unavailable or not permitted.")
        enriched.setdefault("compatibility_status", "unknown")
        enriched.setdefault("benchmark_status", "unknown")
        enriched["enrichment_status"] = "complete" if not errors else "partial"
        enriched["enrichment_errors"] = errors[:20]
        enriched["enriched_at"] = datetime.now(timezone.utc).isoformat()
        return enriched
