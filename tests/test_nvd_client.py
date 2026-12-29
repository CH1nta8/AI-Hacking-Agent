import json
import urllib.parse

import pytest

from ai_hacking_agent.nvd_client import NVDClient, NVDLookupError
from ai_hacking_agent.cli import build_parser


class FakeResponse:
    status = 200

    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit):
        assert limit >= len(self.payload)
        return self.payload


class FakeOpener:
    def __init__(self, response):
        self.response = response
        self.request = None

    def open(self, request, timeout):
        self.request = request
        assert timeout == 10.0
        return self.response


def _nvd_payload(cve_id="CVE-2025-12345"):
    return {
        "vulnerabilities": [{
            "cve": {
                "id": cve_id,
                "published": "2025-01-01T00:00:00.000",
                "lastModified": "2025-01-02T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "Example vulnerability"}],
                "metrics": {"cvssMetricV31": [{
                    "type": "Primary", "source": "security@example.org",
                    "cvssData": {"version": "3.1", "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                }]},
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-79"}]}],
                "references": [{"url": "https://example.org/advisory"}]
            }
        }]
    }


def test_nvd_lookup_returns_bounded_official_record_and_metric_provenance(monkeypatch):
    opener = FakeOpener(FakeResponse(_nvd_payload()))
    monkeypatch.setattr("ai_hacking_agent.nvd_client.urllib.request.build_opener",
                        lambda handler: opener)
    result = NVDClient().lookup_cve("cve-2025-12345")
    assert result["status"] == "found"
    assert result["nvd_record_verified"] is True
    assert result["cvss"]["base_score"] == 9.8
    assert result["cvss"]["source"] == "security@example.org"
    assert result["cwe_ids"] == ["CWE-79"]
    query = urllib.parse.urlparse(opener.request.full_url).query
    assert urllib.parse.parse_qs(query) == {"cveId": ["CVE-2025-12345"]}


def test_nvd_lookup_not_found(monkeypatch):
    opener = FakeOpener(FakeResponse({"totalResults": 0, "vulnerabilities": []}))
    monkeypatch.setattr("ai_hacking_agent.nvd_client.urllib.request.build_opener",
                        lambda handler: opener)
    result = NVDClient().lookup_cve("CVE-2025-12345")
    assert result["status"] == "not_found"
    assert result["nvd_record_verified"] is False


def test_nvd_lookup_rejects_identity_mismatch(monkeypatch):
    opener = FakeOpener(FakeResponse(_nvd_payload("CVE-2024-99999")))
    monkeypatch.setattr("ai_hacking_agent.nvd_client.urllib.request.build_opener",
                        lambda handler: opener)
    with pytest.raises(NVDLookupError):
        NVDClient().lookup_cve("CVE-2025-12345")


def test_nvd_client_rejects_oversized_response(monkeypatch):
    class Oversized:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, limit): return b"x" * limit

    monkeypatch.setattr("ai_hacking_agent.nvd_client.urllib.request.build_opener",
                        lambda handler: FakeOpener(Oversized()))
    with pytest.raises(NVDLookupError, match="2 MB"):
        NVDClient().lookup_cve("CVE-2025-12345")


def test_lookup_cve_cli_requires_explicit_network_opt_in():
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["vulnerability", "lookup-cve", "CVE-2025-12345"])
    args = parser.parse_args(["vulnerability", "lookup-cve", "CVE-2025-12345",
                              "--allow-network"])
    assert args.allow_network is True
