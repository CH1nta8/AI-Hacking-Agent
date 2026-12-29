"""Generate a human-reviewable Markdown security report."""
from datetime import datetime, timezone
from typing import Any


def _escape(value: Any) -> str:
    """Escape untrusted single-line Markdown fields to prevent heading/link injection."""
    text = str(value).replace("\\", "\\\\")
    for char in ("&", "<", ">", "`", "*", "_", "{", "}", "[", "]", "(", ")", "#", "+", "-", "!", "|"):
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
        accepted = item.get("cve_associations", [])
        accepted = [entry for entry in accepted if isinstance(entry, dict)
                    and entry.get("review_status") == "accepted"] if isinstance(accepted, list) else []
        if accepted:
            lines.extend(["**Analyst-accepted CVE associations**", ""])
            for association in accepted[:50]:
                lines.append(f"- **{_escape(association.get('cve_id', 'Unknown CVE'))}** "
                    f"(CPE: {_escape(association.get('product_cpe', 'Not specified'))}; "
                    f"evidence: {_escape(association.get('evidence_reference', 'Not specified'))})")
                cvss = association.get("cvss")
                if isinstance(cvss, dict):
                    lines.append(f"  - Official recorded CVSS {_escape(cvss.get('version', ''))}: "
                        f"{_escape(cvss.get('base_score', 'unavailable'))} "
                        f"({_escape(cvss.get('severity', 'unrated'))}); "
                        f"metric source: {_escape(cvss.get('metric_source', 'not supplied'))}; "
                        f"type: {_escape(cvss.get('metric_type', 'not supplied'))}.")
                    if cvss.get("vector"):
                        lines.append(f"  - Vector: {_escape(cvss['vector'])}; "
                            f"record: {_escape(cvss.get('record_source', 'unknown'))}.")
                references = association.get("references", [])
                if isinstance(references, list):
                    for reference in references[:20]:
                        if isinstance(reference, dict) and isinstance(reference.get("url"), str):
                            tags = reference.get("tags", [])
                            tags = [tag for tag in tags[:10] if isinstance(tag, str)] if isinstance(tags, list) else []
                            lines.append(f"  - CVE reference: {_escape(reference['url'])} "
                                f"(source: {_escape(reference.get('source', 'not supplied'))}; "
                                f"tags: {_escape(', '.join(tags))}).")
            lines.append("")
        estimates = item.get("provisional_cvss_estimates", [])
        estimates = estimates if isinstance(estimates, list) else []
        if estimates:
            lines.extend(["**Platform provisional CVSS estimates (not official CVE scores)**", ""])
            for estimate in estimates[:20]:
                if not isinstance(estimate, dict) or estimate.get("score_origin") != "platform_provisional_estimate":
                    continue
                lines.append(f"- Provisional CVSS {_escape(estimate.get('version', ''))}: "
                    f"{_escape(estimate.get('base_score', 'unrated'))} "
                    f"({_escape(estimate.get('severity', 'unrated'))}); "
                    f"vector: {_escape(estimate.get('vector', 'not supplied'))}. "
                    "Requires analyst validation.")
            lines.append("")
        lines.append("")
    lines.extend(["## Limitations", "",
                  "- Findings are not independently confirmed by report generation.",
                  "- Severity and impact require analyst review.",
                  "- Do not include personal data, credentials, or unrelated customer data.",
                  ""])
    return "\n".join(lines)
