"""Generate a human-reviewable Markdown security report."""
from datetime import datetime, timezone
from typing import Any

def render_report(title: str, program: str, findings: list[dict[str, Any]]) -> str:
    lines = [f"# {title}", "", f"**Program:** {program}",
             f"**Generated:** {datetime.now(timezone.utc).isoformat()}",
             "", "> Draft report. Validate authorization, reproduce safely, remove secrets, and obtain human approval before submission.", "",
             "## Executive summary", "", f"Total findings: **{len(findings)}**", "",
             "## Findings", ""]
    if not findings:
        lines.append("No findings were supplied.")
    for index, item in enumerate(findings, 1):
        lines.extend([f"### {index}. {item.get('title', 'Untitled')}",
                      f"- **Target:** {item.get('target', 'Not specified')}",
                      f"- **Severity:** {item.get('severity', 'unrated')}",
                      f"- **Status:** {item.get('status', 'needs-review')}", "",
                      str(item.get("description", "No description supplied.")), "", "**Evidence**", ""])
        evidence = item.get("evidence", [])
        if not evidence:
            lines.append("- No evidence attached.")
        else:
            for entry in evidence:
                lines.append(f"- {str(entry)[:500]}")
        lines.append("")
    lines.extend(["## Limitations", "",
                  "- Findings are not independently confirmed by report generation.",
                  "- Severity and impact require analyst review.",
                  "- Do not include personal data, credentials, or unrelated customer data.",
                  ""])
    return "\n".join(lines)
