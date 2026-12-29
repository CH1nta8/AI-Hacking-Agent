"""Read-only GitHub discovery and bounded repository intelligence enrichment."""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
from typing import Any


class DiscoveryError(RuntimeError):
    pass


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
        return build_opener(_RejectRedirects()).open(request, timeout=timeout)

    def _request_json(self, url: str, *, allow_not_found: bool = False) -> Any:
        parsed = urlparse(url)
        if (parsed.scheme != "https" or parsed.hostname != "api.github.com"
                or parsed.username or parsed.password or parsed.fragment):
            raise DiscoveryError("GitHub API URL failed its host and scheme allowlist.")
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "AI-Hacking-Agent-Discovery",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        token = os.getenv("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = Request(url, headers=headers)
        try:
            with self._open_request(request, timeout=self.timeout) as response:
                if response.status != 200:
                    raise DiscoveryError(f"GitHub API returned HTTP {response.status}.")
                raw = response.read(self.MAX_RESPONSE_BYTES + 1)
            if len(raw) > self.MAX_RESPONSE_BYTES:
                raise DiscoveryError("GitHub API response exceeded 2 MB.")
            return json.loads(raw.decode("utf-8"))
        except HTTPError as exc:
            if exc.code == 404 and allow_not_found:
                return None
            if exc.code == 403:
                raise DiscoveryError("GitHub API rate limit or permission restriction; retry later or configure GITHUB_TOKEN.") from None
            raise DiscoveryError(f"GitHub API returned HTTP {exc.code}.") from None
        except (URLError, TimeoutError, OSError):
            raise DiscoveryError("GitHub API could not be reached.") from None
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise DiscoveryError("GitHub returned invalid JSON.") from None

    def search(self, query: str, limit: int = 10) -> list[dict[str, Any]]:
        if not isinstance(query, str) or not query.strip() or len(query) > 200:
            raise ValueError("Provide a search query of 1 to 200 characters.")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 30:
            raise ValueError("Discovery limit must be between 1 and 30.")
        params = urlencode({"q": query.strip(), "sort": "updated", "order": "desc", "per_page": limit})
        data = self._request_json(f"{self.SEARCH}?{params}")
        items = data.get("items", []) if isinstance(data, dict) else []
        results = []
        for item in items:
            if not isinstance(item, dict) or not item.get("html_url"):
                continue
            license_data = item.get("license") or {}
            results.append({
                "name": item.get("full_name", ""),
                "url": item.get("html_url", ""),
                "description": (item.get("description") or "")[:500],
                "stars": int(item.get("stargazers_count") or 0),
                "language": item.get("language"),
                "license": license_data.get("spdx_id", "unknown") if isinstance(license_data, dict) else "unknown",
                "last_pushed": item.get("pushed_at"),
                "archived": bool(item.get("archived", False)),
                "topics": item.get("topics", [])[:20] if isinstance(item.get("topics"), list) else [],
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
        errors = []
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
            "forks": int(repo.get("forks_count") or 0),
            "open_issues": int(repo.get("open_issues_count") or 0),
            "repo_size_kb": int(repo.get("size") or 0),
            "has_issues": bool(repo.get("has_issues", False)),
            "topics": repo.get("topics", [])[:30] if isinstance(repo.get("topics"), list) else enriched.get("topics", []),
        })
        release = self._request_json(base + "/releases/latest", allow_not_found=True)
        enriched["latest_release"] = release.get("tag_name") if isinstance(release, dict) else None
        enriched["latest_release_published_at"] = release.get("published_at") if isinstance(release, dict) else None
        enriched["latest_release_prerelease"] = bool(release.get("prerelease", False)) if isinstance(release, dict) else False
        community = self._request_json(base + "/community/profile", allow_not_found=True)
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
            errors.append("Community profile unavailable.")
        advisories = self._request_json(base + "/security/advisories?per_page=100", allow_not_found=True)
        if isinstance(advisories, list):
            enriched["security_advisory_status"] = "available"
            enriched["security_advisory_count"] = len(advisories)
        else:
            enriched["security_advisory_status"] = "unavailable"
            enriched["security_advisory_count"] = None
            errors.append("Public security-advisory endpoint unavailable or not permitted.")
        sbom = self._request_json(base + "/dependency-graph/sbom", allow_not_found=True)
        packages = sbom.get("sbom", {}).get("packages", []) if isinstance(sbom, dict) else None
        if isinstance(packages, list):
            enriched["sbom_available"] = True
            enriched["dependency_count"] = max(0, len(packages) - 1)
        else:
            enriched["sbom_available"] = False
            enriched["dependency_count"] = None
            errors.append("Dependency SBOM unavailable or not permitted.")
        enriched["enrichment_status"] = "complete" if not errors else "partial"
        enriched["enrichment_errors"] = errors
        enriched["enriched_at"] = datetime.now(timezone.utc).isoformat()
        return enriched
