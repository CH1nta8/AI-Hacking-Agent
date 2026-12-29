"""Store and evaluate discovered tools without installing or executing them."""
from dataclasses import dataclass, asdict
from datetime import datetime, timezone

@dataclass
class Candidate:
    name: str
    source_url: str
    category: str
    license: str = "unknown"
    last_release: str = ""
    maintenance_notes: str = ""
    security_notes: str = ""
    compatibility: str = "unknown"
    reviewed: bool = False
    approved_for_integration: bool = False

    def validate(self) -> None:
        if not self.name.strip() or not self.source_url.startswith(("https://github.com/", "https://")):
            raise ValueError("Candidate requires a name and HTTPS source URL.")
        if self.approved_for_integration and not self.reviewed:
            raise ValueError("A candidate must be reviewed before approval.")

    def to_dict(self) -> dict[str, object]:
        self.validate()
        return asdict(self)

def review_checklist() -> list[str]:
    return ["license compatibility", "repository ownership and provenance",
            "maintenance and release activity", "known vulnerabilities and security posture",
            "dependency and supply-chain review", "runtime permissions and data access",
            "Python/OS/tool compatibility", "benchmarks and practical relevance",
            "manual approval before integration"]

def catalog_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()
