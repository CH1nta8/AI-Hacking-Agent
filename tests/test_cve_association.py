import gzip
import hashlib
import json

import pytest

from ai_hacking_agent.core.cve_association import CVEFindingAssociationService, validate_exact_cpe
from ai_hacking_agent.storage.database import Database
from ai_hacking_agent.vulnerability_database import VulnerabilityDatabase


CPE = "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"


def _feed():
    record = {"cve": {
        "id": "CVE-2026-12345", "published": "2026-01-01T00:00:00.000",
        "lastModified": "2026-12-01T00:00:00.000", "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "Example vulnerability"}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "source": "nvd@nist.gov",
            "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL",
                         "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
        "references": [{"url": "https://example.org/advisory",
            "source": "vendor@example.org", "tags": ["Vendor Advisory"]}],
        "configurations": [{"nodes": [{"cpeMatch": [{"criteria": CPE, "vulnerable": True}]}]}],
    }}
    raw = json.dumps({"vulnerabilities": [record]}).encode()
    meta = (f"size:{len(raw)}\nsha256:{hashlib.sha256(raw).hexdigest()}\n").encode()
    return meta, gzip.compress(raw)


def test_exact_cpe_candidate_requires_analyst_acceptance(tmp_path):
    findings = Database(tmp_path / "findings.sqlite")
    finding_id = findings.add_finding("Known component", "example.com", "high",
        "A component version was identified.", [{"source": "inventory", "evidence_reference": "evidence://inventory/component-1", "cpe": CPE}], "dedupe-1")
    vulnerabilities = VulnerabilityDatabase(tmp_path / "vuln.sqlite")
    meta, payload = _feed()
    vulnerabilities.ingest_compressed_feed("2026", meta, payload)
    service = CVEFindingAssociationService(findings, vulnerabilities)
    result = service.suggest(finding_id, CPE, "evidence://inventory/component-1")
    assert result["candidate_count"] == 1
    candidate = result["candidates"][0]
    assert candidate["review_status"] == "candidate"
    assert candidate["references"] == [{"url": "https://example.org/advisory",
        "source": "vendor@example.org", "tags": ["Vendor Advisory"]}]
    metric = json.loads(candidate["cvss_json"])
    assert metric["official_record_verified"] is True
    assert metric["score_origin"] == "NVD_recorded_CVSS_metric"
    assert metric["record_feed_sha256"] == hashlib.sha256(gzip.decompress(payload)).hexdigest()
    assert result["automatic_assignment"] is False
    accepted = service.review(candidate["association_id"], "accepted", "analyst",
                              "Product and version evidence verified.")
    assert accepted["review_status"] == "accepted"
    with pytest.raises(ValueError, match="Only pending"):
        service.review(candidate["association_id"], "rejected", "analyst", "second decision")
    assert service.list_for_finding(finding_id)[0]["reviewed_by"] == "analyst"
    assert findings.verify_audit_chain()["valid"] is True


def test_no_exact_cpe_match_does_not_assign_similar_cve_and_can_estimate_cvss(tmp_path):
    findings = Database(tmp_path / "findings.sqlite")
    finding_id = findings.add_finding("Unmatched component", "example.com", "medium",
        "No exact CPE candidate.", [{"evidence_reference": "evidence://inventory/component-2",
        "cpe": "cpe:2.3:a:vendor:product:2.0:*:*:*:*:*:*:*"}], "dedupe-2")
    vulnerabilities = VulnerabilityDatabase(tmp_path / "vuln.sqlite")
    meta, payload = _feed()
    vulnerabilities.ingest_compressed_feed("2026", meta, payload)
    service = CVEFindingAssociationService(findings, vulnerabilities)
    different = "cpe:2.3:a:vendor:product:2.0:*:*:*:*:*:*:*"
    result = service.suggest(finding_id, different, "evidence://inventory/component-2",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N")
    assert result["candidate_count"] == 0
    assert result["candidates"] == []
    assert result["provisional_cvss_estimate"]["score_origin"] == "platform_provisional_estimate"
    assert result["provisional_cvss_estimate"]["official_source_verified"] is False
    assert result["provisional_cvss_estimate"]["score_origin"] == "platform_provisional_estimate"
    persisted = findings.list_finding_cvss_estimates(finding_id)
    assert len(persisted) == 1
    assert persisted[0]["official_source_verified"] == 0


@pytest.mark.parametrize("cpe", [
    "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
    "cpe:2.3:a:*:product:1.0:*:*:*:*:*:*:*",
    "cpe:2.3:a:vendor:product:1.0:*",
    "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:* extra",
])
def test_exact_cpe_rejects_wildcard_or_malformed_product_evidence(cpe):
    with pytest.raises(ValueError):
        validate_exact_cpe(cpe)


def test_cve_candidate_requires_evidence_reference_bound_to_finding(tmp_path):
    findings = Database(tmp_path / "findings.sqlite")
    finding_id = findings.add_finding("Issue", "example.com", "low", "Description",
        [{"evidence_reference": "evidence://actual/item-1", "cpe": CPE}], "dedupe-bound-evidence")
    service = CVEFindingAssociationService(findings, VulnerabilityDatabase(tmp_path / "vuln.sqlite"))
    with pytest.raises(ValueError, match="Evidence must bind"):
        service.suggest(finding_id, CPE, "evidence://invented/item-2")


def test_review_rejects_invalid_decisions_and_missing_reason(tmp_path):
    findings = Database(tmp_path / "findings.sqlite")
    finding_id = findings.add_finding("Issue", "example.com", "low", "Description", [], "dedupe-3")
    vulnerabilities = VulnerabilityDatabase(tmp_path / "vuln.sqlite")
    service = CVEFindingAssociationService(findings, vulnerabilities)
    with pytest.raises(ValueError):
        service.review("missing", "maybe", "operator", "")
    assert service.list_for_finding(finding_id) == []


def test_accepted_cve_associations_are_reported_but_candidates_and_rejections_are_not(tmp_path):
    from ai_hacking_agent.reporting.markdown import render_report
    findings = Database(tmp_path / "findings.sqlite")
    finding_id = findings.add_finding("Known component", "example.com", "high",
        "Description", [{"evidence_reference": "evidence://inventory/component-1", "cpe": CPE}], "dedupe-report")
    vulnerabilities = VulnerabilityDatabase(tmp_path / "vuln.sqlite")
    meta, payload = _feed()
    vulnerabilities.ingest_compressed_feed("2026", meta, payload)
    service = CVEFindingAssociationService(findings, vulnerabilities)
    result = service.suggest(finding_id, CPE, "evidence://inventory/component-1")
    association = result["candidates"][0]
    service.review(association["association_id"], "accepted", "analyst", "Verified exact product version.")
    accepted = findings.list_accepted_cve_associations(finding_id)
    report = render_report("Test", "Program", [{
        "title": "Known component", "target": "example.com", "severity": "high",
        "status": "confirmed", "description": "Description",
        "cve_associations": accepted + [
            dict(association, cve_id="CVE-2026-99999", review_status="rejected"),
            dict(association, cve_id="CVE-2026-88888", review_status="candidate")],
    }])
    assert "CVE\\-2026\\-12345" in report
    assert "CVE-2026-99999" not in report and "CVE-2026-88888" not in report
    assert "Official recorded CVSS" in report and "metric source" in report
    assert "https://example.org/advisory" in report
    from ai_hacking_agent.core.assessment_pipeline import generate_assessment_report
    pipeline_report = generate_assessment_report("Program", "example.com", [{
        "title": "Known component", "target": "example.com", "severity": "high",
        "status": "confirmed", "description": "Description",
        "cve_associations": accepted + [
            dict(association, cve_id="CVE-2026-99999", review_status="candidate")],
        "provisional_cvss_estimates": [{
            "version": "3.1", "base_score": 5.5, "severity": "medium",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            "score_origin": "platform_provisional_estimate",
            "official_source_verified": False,
        }],
    }])
    assert "CVE\\-2026\\-12345" in pipeline_report
    assert "CVE-2026-99999" not in pipeline_report
    assert "Platform provisional CVSS estimates (not official CVE scores)" in pipeline_report


def test_evidence_reference_alone_cannot_support_a_product_version_match(tmp_path):
    findings = Database(tmp_path / "findings.sqlite")
    finding_id = findings.add_finding("Component", "example.com", "high", "Description",
        [{"evidence_reference": "evidence://inventory/component-1",
          "vendor": "vendor", "product": "product", "version": "2.0", "part": "a"}],
        "dedupe-version-evidence")
    service = CVEFindingAssociationService(findings, VulnerabilityDatabase(tmp_path / "vuln.sqlite"))
    with pytest.raises(ValueError, match="exact CPE"):
        service.suggest(finding_id, CPE, "evidence://inventory/component-1")


def test_evidence_reference_rejects_query_and_fragment_components(tmp_path):
    findings = Database(tmp_path / "findings.sqlite")
    finding_id = findings.add_finding("Component", "example.com", "high", "Description",
        [{"evidence_reference": "evidence://inventory/component-1", "cpe": CPE}],
        "dedupe-reference-query")
    service = CVEFindingAssociationService(findings, VulnerabilityDatabase(tmp_path / "vuln.sqlite"))
    with pytest.raises(ValueError, match="opaque identifier"):
        service.suggest(finding_id, CPE, "evidence://inventory/component-1?token=secret")
