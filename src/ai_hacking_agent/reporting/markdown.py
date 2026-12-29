"""Generate a human-reviewable Markdown security report."""
from datetime import datetime, timezone
from typing import Any


def _escape(value: Any) -> str:
    """Escape untrusted single-line Markdown fields to prevent heading/link injection."""
    text = str(value).replace("\\", "\\\\")
    for char in ("&", "<", ">", "`", "*", "_", "{", "}", "[", "]", "(", ")", "#", "+", "-", ".", "!", "|"):
        text = text.replace(char, "\\" + char)
    return " ".join(text.splitlines())


def render_report(title: str, program: str, findings: list[dict[str, Any]]) -> str:
    if not isinstance(title, str) or not isinstance(program, str):
        raise ValueError("Report title and program must be text.")
    if not isinstance(findings, list) or len(findings) > 1000:
        raise ValueError("Report findings must be a list containing at most 1000 items.")
    if not all(isinstance(item, dict) for item in findings):
        raise ValueError("Every report finding must be an object.")
    lines = [f"# {_escape(title)}", "", f"**Program:** {_escape(program)}",
             f"**Generated:** {datetime.now(timezone.utc).isoformat()}",
             "", "> Draft report. Validate authorization, reproduce safely, remove secrets, and obtain human approval before submission.", "",
             "## Executive summary", "", f"Total findings: **{len(findings)}**", "",
             "## Findings", ""]
    if not findings:
        lines.append("No findings were supplied.")
    for index, item in enumerate(findings, 1):
        evidence = item.get("evidence", [])
        if not isinstance(evidence, list):
            evidence = []
        lines.extend([f"### {index}. {_escape(item.get('title', 'Untitled'))}",
                      f"- **Target:** {_escape(item.get('target', 'Not specified'))}",
                      f"- **Severity:** {_escape(item.get('severity', 'unrated'))}",
                      f"- **Status:** {_escape(item.get('status', 'needs-review'))}", "",
                      _escape(item.get("description", "No description supplied.")), "", "**Evidence**", ""])
        if not evidence:
            lines.append("- No evidence attached.")
        else:
            for entry in evidence[:100]:
                if isinstance(entry, (dict, list)):
                    import json
                    rendered = json.dumps(entry, ensure_ascii=False, sort_keys=True)[:1000]
                else:
                    rendered = str(entry)[:1000]
                lines.append(f"- {_escape(rendered)}")
        lines.append("")
    lines.extend(["## Limitations", "",
                  "- Findings are not independently confirmed by report generation.",
                  "- Severity and impact require analyst review.",
                  "- Do not include personal data, credentials, or unrelated customer data.",
                  ""])
    return "\n".join(lines)
