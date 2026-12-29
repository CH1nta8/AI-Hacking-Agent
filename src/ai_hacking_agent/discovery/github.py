"""Read-only GitHub repository discovery. Results are metadata only; nothing is cloned or executed."""
from __future__ import annotations
import json
import os
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from typing import Any


class DiscoveryError(RuntimeError):
    pass


class GitHubDiscovery:
    API = "https://api.github.com/search/repositories"

    def __init__(self, timeout: int = 15) -> None:
        if timeout < 1 or timeout > 60:
            raise ValueError("Discovery timeout must be between 1 and 60 seconds.")
        self.timeout = timeout

    def search(self, query: str, limit: int = 10) -> list[dict[str, Any]]:
        if not isinstance(query, str) or not query.strip() or len(query) > 200:
            raise ValueError("Provide a search query of 1 to 200 characters.")
        if limit < 1 or limit > 30:
            raise ValueError("Discovery limit must be between 1 and 30.")
        params = urlencode({"q": query.strip(), "sort": "updated", "order": "desc", "per_page": limit})
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "AI-Hacking-Agent-Discovery"}
        token = os.getenv("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = Request(f"{self.API}?{params}", headers=headers)
        try:
            with urlopen(request, timeout=self.timeout) as response:
                if response.status != 200:
                    raise DiscoveryError(f"GitHub search returned HTTP {response.status}.")
                raw = response.read(2_000_001)
            if len(raw) > 2_000_000:
                raise DiscoveryError("GitHub search response exceeded 2 MB.")
            data = json.loads(raw.decode("utf-8"))
        except HTTPError as exc:
            if exc.code == 403:
                raise DiscoveryError("GitHub API rate limit or access restriction; retry later or configure GITHUB_TOKEN.") from None
            raise DiscoveryError(f"GitHub search failed with HTTP {exc.code}.") from None
        except (URLError, TimeoutError, OSError):
            raise DiscoveryError("GitHub API could not be reached.") from None
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise DiscoveryError("GitHub returned invalid JSON.") from None
        items = data.get("items", []) if isinstance(data, dict) else []
        results = []
        for item in items:
            if not isinstance(item, dict) or not item.get("html_url"):
                continue
            license_data = item.get("license") or {}
            pushed = item.get("pushed_at")
            results.append({
                "name": item.get("full_name", ""),
                "url": item.get("html_url", ""),
                "description": (item.get("description") or "")[:500],
                "stars": int(item.get("stargazers_count") or 0),
                "language": item.get("language"),
                "license": license_data.get("spdx_id", "unknown") if isinstance(license_data, dict) else "unknown",
                "last_pushed": pushed,
                "archived": bool(item.get("archived", False)),
                "topics": item.get("topics", [])[:20] if isinstance(item.get("topics"), list) else [],
                "review_required": True,
                "auto_install": False,
                "discovered_at": datetime.now(timezone.utc).isoformat(),
            })
        return results
