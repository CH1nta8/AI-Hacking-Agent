from ai_hacking_agent.agents.registry import AgentRegistry
from ai_hacking_agent.agents.recon import PassiveReconAgent
from ai_hacking_agent.agents.code_review import CodeReviewAgent
from ai_hacking_agent.agents.api_review import APIReviewAgent
from ai_hacking_agent.agents.report_review import FindingReviewAgent
from ai_hacking_agent.reporting.markdown import render_report


def test_registry_and_passive_inventory():
    registry = AgentRegistry()
    registry.register(PassiveReconAgent())
    result = registry.run("passive-recon", {"assets": ["HTTPS://Example.com/path", "bad host"]})
    assert result["assets"] == ["example.com"]
    assert result["network_activity"] is False
    assert result["rejected"] == ["bad host"]


def test_registry_rejects_duplicate():
    registry = AgentRegistry()
    registry.register(PassiveReconAgent())
    try:
        registry.register(PassiveReconAgent())
    except ValueError:
        pass
    else:
        raise AssertionError("duplicate agent should be rejected")


def test_registry_rejects_non_object_task():
    registry = AgentRegistry()
    registry.register(PassiveReconAgent())
    try:
        registry.run("passive-recon", [])
    except ValueError:
        pass
    else:
        raise AssertionError("non-object task should be rejected")


def test_code_review_is_local_and_redacts_possible_secrets(tmp_path):
    source = tmp_path / "sample.py"
    secret = "super-secret-value-123"
    source.write_text(
        f'API_KEY = "{secret}"\\nrequests.get(url, verify=False)\\n', encoding="utf-8"
    )
    result = CodeReviewAgent().run({"path": str(source)})
    assert result["status"] == "completed"
    assert any(x["rule_id"] == "tls-verification-disabled" for x in result["findings"])
    secret_finding = next(x for x in result["findings"] if x["rule_id"] == "possible-hardcoded-secret")
    assert secret not in str(secret_finding)
    assert "redacted" in secret_finding["evidence"]


def test_api_review_offline_and_malformed_components():
    result = APIReviewAgent().run({
        "spec": {"openapi": "3.0.0", "components": [], "paths": {"/x": {"get": {}}}}
    })
    assert result["status"] == "completed"
    assert result["network_activity"] is False


def test_api_review_rejects_non_object_paths():
    result = APIReviewAgent().run({"spec": {"paths": []}})
    assert result["status"] == "rejected"


def test_passive_recon_bounds_input_and_rejects_non_strings():
    result = PassiveReconAgent().run({"assets": ["good.example", 123, "x" * 3000]})
    assert result["assets"] == ["good.example"]
    assert len(result["rejected"]) == 2
    assert result["network_activity"] is False


def test_finding_review_marks_invalid_and_missing_evidence():
    result = FindingReviewAgent().run({"findings": [None, {"title": "Issue"}]})
    assert result["reviews"][0]["review_status"] == "invalid"
    assert result["reviews"][1]["review_status"] == "needs-evidence"


def test_report_escapes_untrusted_markdown_fields():
    report = render_report("# Injected", "[Program](https://evil.test)", [{
        "title": "Finding\\n## Injected heading",
        "target": "example.test",
        "severity": "high",
        "description": "Description",
        "evidence": ["<script>alert(1)</script>"],
    }])
    assert "## Injected heading" not in report
    assert "[Program](" not in report
    assert "<script>" not in report


def test_report_contains_warning():
    report = render_report("Test", "Program A", [])
    assert "Draft report" in report
    assert "No findings" in report


def test_network_review_parses_nmap_xml_without_network():
    from ai_hacking_agent.agents.network_review import NetworkReviewAgent
    xml = '<nmaprun><host><status state="up"/><address addr="93.184.216.34" addrtype="ipv4"/><ports><port protocol="tcp" portid="23"><state state="open"/><service name="telnet" product="Example"/></port></ports></host></nmaprun>'
    result = NetworkReviewAgent().run({"xml": xml})
    assert result["network_activity"] is False
    assert result["hosts_reviewed"] == 1
    assert result["open_ports_reported"] == 1
    assert result["findings"][0]["rule_id"] == "open-tcp-port-23"
    assert result["findings"][0]["service"] == "telnet"


def test_mobile_review_flags_debuggable_manifest():
    from ai_hacking_agent.agents.mobile_review import MobileReviewAgent
    xml = '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.app"><application android:debuggable="true" android:usesCleartextTraffic="true"/></manifest>'
    result = MobileReviewAgent().run({"manifest_xml": xml})
    assert {x["rule_id"] for x in result["findings"]} >= {"android-debuggable", "android-cleartext-traffic"}


def test_cloud_review_flags_public_ingress():
    from ai_hacking_agent.agents.cloud_review import CloudConfigReviewAgent
    result = CloudConfigReviewAgent().run({"content": 'cidr_blocks = ["0.0.0.0/0"]'})
    assert "public-ingress" in {x["rule_id"] for x in result["findings"]}


def test_cloud_review_matches_public_ingress_and_privileged_container():
    from ai_hacking_agent.agents.cloud_review import CloudConfigReviewAgent
    result = CloudConfigReviewAgent().run({"content": 'cidr_blocks = ["0.0.0.0/0"]\nprivileged: true'})
    assert {"public-ingress", "privileged-container"} <= {x["rule_id"] for x in result["findings"]}


def test_network_review_rejects_entity_declarations():
    from ai_hacking_agent.agents.network_review import NetworkReviewAgent
    result = NetworkReviewAgent().run({"xml": '<!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>'})
    assert result["status"] == "rejected"


def test_passive_recon_adds_intelligence_without_changing_assets_contract():
    from ai_hacking_agent.agents.recon import PassiveReconAgent
    result = PassiveReconAgent().run({"assets": ["api.example.com", "dev.example.com", "192.0.2.10"]})
    assert result["assets"] == ["api.example.com", "dev.example.com", "192.0.2.10"]
    assert result["summary"]["subdomains"] == 2
    assert "api-surface" in result["asset_details"][0]["service_hints"]


def test_mobile_review_rejects_entity_declarations():
    from ai_hacking_agent.agents.mobile_review import MobileReviewAgent
    result = MobileReviewAgent().run({"manifest_xml": '<!DOCTYPE x [<!ENTITY a "b">]><manifest/>'})
    assert result["status"] == "rejected"

from ai_hacking_agent.agents.api_review import APIReviewAgent

def test_api_review_detects_security_override_duplicate_ids_and_missing_responses():
    spec = {
        "openapi": "3.1.0",
        "info": {"title": "Example", "version": "1"},
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "security": [{"bearer": []}],
        "paths": {
            "/one": {"get": {"operationId": "same", "security": [], "responses": {}}},
            "/two": {"post": {"operationId": "same", "responses": {"200": {"description": "ok"}}}},
        },
    }
    result = APIReviewAgent().run({"spec": spec})
    rules = {item["rule_id"] for item in result["findings"]}
    assert {"operation-security-disabled", "duplicate-operation-id", "missing-operation-responses"} <= rules
    assert result["operations_reviewed"] == 2
    assert result["network_activity"] is False


def test_api_review_flags_http_server_and_missing_api_metadata():
    result = APIReviewAgent().run({"spec": {
        "openapi": "3.0.3", "info": {}, "servers": [{"url": "http://api.example.test"}],
        "paths": {},
    }})
    rules = {item["rule_id"] for item in result["findings"]}
    assert {"insecure-server-scheme", "incomplete-api-metadata"} <= rules


def test_api_review_rejects_unsupported_versions_and_bad_security_shape():
    agent = APIReviewAgent()
    assert agent.run({"spec": {"openapi": "2.0", "paths": {}}})["status"] == "rejected"
    assert agent.run({"spec": {"openapi": "3.0.0", "security": {}, "paths": {}}})["status"] == "rejected"


def test_cloud_review_detects_multiple_kubernetes_and_iam_risks():
    from ai_hacking_agent.agents.cloud_review import CloudConfigReviewAgent
    source = '''
securityContext:
  runAsNonRoot: false
  allowPrivilegeEscalation: true
volumes:
  - hostPath:
      path: /var/run
image: example/app:latest
Action: ["*"]
'''
    result = CloudConfigReviewAgent().run({"content": source})
    rules = {item["rule_id"] for item in result["findings"]}
    assert {"container-root-user", "privilege-escalation", "host-path-volume",
            "mutable-latest-image", "iam-wildcard-actions"} <= rules


def test_mobile_review_flags_sensitive_permissions_and_legacy_cleartext_default():
    from ai_hacking_agent.agents.mobile_review import MobileReviewAgent
    xml = '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="x"><uses-sdk android:targetSdkVersion="27"/><uses-permission android:name="android.permission.READ_SMS"/><application/></manifest>'
    result = MobileReviewAgent().run({"manifest_xml": xml})
    rules = {item["rule_id"] for item in result["findings"]}
    assert {"android-sensitive-permission", "android-cleartext-traffic"} <= rules
    assert result["target_sdk"] == 27

import socket
from ai_hacking_agent.agents.network_probe import LiveNetworkProbeAgent

def test_live_network_probe_is_bounded_and_sends_no_payload(monkeypatch):
    calls = []
    class FakeSocket:
        def __enter__(self): return self
        def __exit__(self, *args): return False
    def connect(address, timeout):
        calls.append((address, timeout))
        return FakeSocket()
    monkeypatch.setattr(socket, "getaddrinfo",
        lambda *a, **k: [(None, None, None, None, ("93.184.216.34", 0))])
    monkeypatch.setattr(socket, "create_connection", connect)
    result = LiveNetworkProbeAgent().run({"target": "example.com", "ports": [80, 443]})
    assert result["status"] == "completed"
    assert result["request_count"] == 2
    assert all(timeout == 1.5 for _, timeout in calls)
    assert [x["state"] for x in result["ports_checked"]] == ["open", "open"]


def test_live_network_probe_blocks_private_dns_and_rejects_excess_ports(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo",
        lambda *a, **k: [(None, None, None, None, ("127.0.0.1", 0))])
    agent = LiveNetworkProbeAgent()
    assert agent.run({"target": "localhost", "ports": [80]})["status"] == "blocked"
    assert agent.run({"target": "example.com", "ports": [80] * 9})["status"] == "rejected"
    assert agent.run({"target": "example.com", "ports": [1]})["status"] == "rejected"


def test_passive_recon_merges_provenance_and_observation_history():
    from ai_hacking_agent.agents.recon import PassiveReconAgent
    result = PassiveReconAgent().run({
        "assets": ["api.example.com"],
        "observations": [
            {"asset": "api.example.com", "source": "asset-export", "confidence": 0.7,
             "observed_at": "2026-12-20T10:00:00Z"},
        ],
        "certificate_transparency": [
            {"name_value": chr(10).join(["*.example.com", "api.example.com", "admin.example.com"]),
             "entry_timestamp": "2026-12-22T12:00:00Z"}
        ],
        "dns_records": [
            {"name": "api.example.com", "type": "CNAME", "value": "edge.example.net",
             "source": "dns-export", "confidence": 0.9}
        ],
    })
    assert result["status"] == "completed"
    api = next(x for x in result["asset_details"] if x["asset"] == "api.example.com")
    assert {"user-inventory", "asset-export", "certificate-transparency-export", "dns-export"} <= set(api["sources"])
    assert api["confidence"] == 1.0
    assert api["first_seen"].startswith("2026-12-20")
    assert any(x["relation"] == "cname" and x["target"] == "edge.example.net"
               for x in result["relationships"])
    assert result["summary"]["dns_records"] == 1
    assert result["network_activity"] is False


def test_passive_recon_rejects_bad_confidence_and_timezone():
    from ai_hacking_agent.agents.recon import PassiveReconAgent
    agent = PassiveReconAgent()
    assert agent.run({"observations": [{"asset": "x.example", "confidence": 2}]})["status"] == "rejected"
    assert agent.run({"observations": [{"asset": "x.example",
        "observed_at": "2026-12-20T10:00:00"}]})["status"] == "rejected"


def test_passive_recon_accepts_crt_wildcard_and_deduplicates_names():
    from ai_hacking_agent.agents.recon import PassiveReconAgent
    result = PassiveReconAgent().run({"certificate_transparency": [
        {"name_value": chr(10).join(["*.example.com", "api.example.com", "api.example.com"])}
    ]})
    assert result["summary"]["total"] == 2
    api = next(x for x in result["asset_details"] if x["asset"] == "api.example.com")
    assert "certificate-transparency-export" in api["sources"]


def test_api_review_builds_offline_endpoint_plan_and_merges_parameters():
    result = APIReviewAgent().run({"spec": {
        "openapi": "3.0.3", "info": {"title": "Inventory", "version": "1"},
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "security": [{"bearer": []}],
        "paths": {"/items/{id}": {
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}},
                           {"name": "limit", "in": "query", "schema": {"type": "integer"}}],
            "get": {"operationId": "getItem",
                    "parameters": [{"name": "limit", "in": "query", "required": True}],
                    "responses": {"200": {"description": "ok"}}},
        }},
    }})
    endpoint = result["endpoint_plan"][0]
    assert result["network_activity"] is False
    assert (endpoint["method"], endpoint["path"], endpoint["operation_id"]) == ("GET", "/items/{id}", "getItem")
    params = {(p["in"], p["name"]): p for p in endpoint["parameters"]}
    assert params[("path", "id")]["required"] is True
    assert params[("query", "limit")]["required"] is True
    assert endpoint["security"] == "declared"


def test_api_review_endpoint_plan_counts_unresolved_refs_and_is_bounded():
    paths = {f"/resource/{i}": {"parameters": [{"$ref": "#/components/parameters/Id"}],
             "get": {"security": [], "responses": {"200": {"description": "ok"}}}}
             for i in range(505)}
    result = APIReviewAgent().run({"spec": {
        "openapi": "3.1.0", "info": {"title": "T", "version": "1"}, "paths": paths,
    }})
    assert len(result["endpoint_plan"]) == 500
    assert result["endpoint_plan_truncated"] is True
    assert result["endpoint_plan"][0]["unresolved_parameter_refs"] == 1
    assert result["endpoint_plan"][0]["security"] == "explicitly-disabled"


def test_network_review_requires_nmap_root_and_valid_ip_and_skips_down_hosts():
    from ai_hacking_agent.agents.network_review import NetworkReviewAgent
    agent = NetworkReviewAgent()
    assert agent.run({"xml": "<root><host/></root>"})["status"] == "rejected"
    xml = ('<nmaprun><host><status state="down"/><address addr="93.184.216.34" addrtype="ipv4"/>'
           '<ports><port protocol="tcp" portid="23"><state state="open"/></port></ports></host>'
           '<host><status state="up"/><address addr="not-an-ip" addrtype="ipv4"/></host></nmaprun>')
    result = agent.run({"xml": xml})
    assert result["status"] == "completed"
    assert result["hosts_reviewed"] == 0
    assert result["findings"] == []


def test_network_review_bounds_utf8_and_port_records():
    from ai_hacking_agent.agents.network_review import NetworkReviewAgent
    agent = NetworkReviewAgent()
    assert agent.run({"xml": "<nmaprun>" + ("é" * 1_100_000) + "</nmaprun>"})["status"] == "rejected"
    ports = "".join(f'<port protocol="tcp" portid="{i % 65535 + 1}"><state state="closed"/></port>'
                    for i in range(agent.MAX_PORTS + 1))
    xml = '<nmaprun><host><address addr="93.184.216.34" addrtype="ipv4"/><ports>' + ports + '</ports></host></nmaprun>'
    assert agent.run({"xml": xml})["status"] == "rejected"


def test_live_network_probe_validates_hostnames_and_dns_answer_budget(monkeypatch):
    import socket
    from ai_hacking_agent.agents.network_probe import LiveNetworkProbeAgent
    agent = LiveNetworkProbeAgent()
    assert agent.run({"target": "https://example.com", "ports": [443]})["status"] == "rejected"
    assert agent.run({"target": "bad host", "ports": [443]})["status"] == "rejected"
    monkeypatch.setattr(socket, "getaddrinfo",
        lambda *a, **k: [(None, None, None, None, (f"93.184.216.{i}", 0)) for i in range(1, 34)])
    assert agent.run({"target": "example.com", "ports": [443]})["status"] == "blocked"


def test_live_network_probe_deduplicates_ports_and_connects_to_pinned_ip(monkeypatch):
    import socket
    from ai_hacking_agent.agents.network_probe import LiveNetworkProbeAgent
    calls = []
    class FakeSocket:
        def __enter__(self): return self
        def __exit__(self, *args): return False
    monkeypatch.setattr(socket, "getaddrinfo",
        lambda *a, **k: [(None, None, None, None, ("93.184.216.34", 0))])
    monkeypatch.setattr(socket, "create_connection",
        lambda address, timeout: (calls.append((address, timeout)) or FakeSocket()))
    result = LiveNetworkProbeAgent().run({"target": "EXAMPLE.com.", "ports": [443, 443]})
    assert result["status"] == "completed"
    assert result["target"] == "example.com"
    assert result["request_count"] == 1
    assert calls == [(("93.184.216.34", 443), 1.5)]


def test_mobile_review_parses_text_manifest_and_flags_component_risks():
    from ai_hacking_agent.agents.mobile_review import MobileReviewAgent
    xml = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.app">'
           '<uses-sdk android:minSdkVersion="23" android:targetSdkVersion="33"/>'
           '<uses-permission android:name="android.permission.READ_SMS"/>'
           '<application android:debuggable="true" android:allowBackup="true">'
           '<activity android:name=".Main" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/></intent-filter></activity>'
           '</application></manifest>')
    result = MobileReviewAgent().run({"manifest_xml": xml})
    rules = {item["rule_id"] for item in result["findings"]}
    assert {"android-debuggable", "android-backup-enabled", "android-sensitive-permission",
            "android-exported-component", "android-exported-no-permission"} <= rules
    assert result["target_sdk"] == 33 and result["min_sdk"] == 23
    assert result["network_activity"] is False


def test_mobile_review_reads_apk_without_extracting_or_executing(tmp_path):
    import zipfile
    from ai_hacking_agent.agents.mobile_review import MobileReviewAgent
    apk = tmp_path / "sample.apk"
    manifest = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="sample.app">'
                '<uses-sdk android:targetSdkVersion="27"/>'
                '<application android:debuggable="true"/></manifest>')
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr("classes.dex", b"not-a-dex")
        archive.writestr("lib/arm64-v8a/libsample.so", b"native")
    result = MobileReviewAgent().run({"apk_path": str(apk)})
    assert result["status"] == "rejected"
    assert result["network_activity"] is False


def test_mobile_review_apk_text_manifest_and_archive_metadata(tmp_path):
    import zipfile
    from ai_hacking_agent.agents.mobile_review import MobileReviewAgent
    apk = tmp_path / "sample.apk"
    manifest = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="sample.app">'
                '<uses-sdk android:targetSdkVersion="33"/>'
                '<application android:debuggable="true"/></manifest>')
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest)
    result = MobileReviewAgent().run({"apk_path": str(apk)})
    assert result["status"] == "completed"
    assert result["source_type"] == "apk"
    assert result["manifest_format"] == "text-xml"
    assert result["package"] == "sample.app"
    assert result["archive_entries"] == 1
    assert result["execution_performed"] is False


def test_mobile_review_rejects_zip_slip_duplicate_and_missing_manifest(tmp_path):
    import zipfile
    from ai_hacking_agent.agents.mobile_review import MobileReviewAgent
    agent = MobileReviewAgent()
    missing = tmp_path / "missing.apk"
    with zipfile.ZipFile(missing, "w") as archive:
        archive.writestr("classes.dex", b"x")
    assert agent.run({"apk_path": str(missing)})["status"] == "rejected"
    traversal = tmp_path / "traversal.apk"
    with zipfile.ZipFile(traversal, "w") as archive:
        archive.writestr("../manifest", b"x")
    assert agent.run({"apk_path": str(traversal)})["status"] == "rejected"


def test_mobile_review_rejects_invalid_and_entity_manifest():
    from ai_hacking_agent.agents.mobile_review import MobileReviewAgent
    agent = MobileReviewAgent()
    assert agent.run({"manifest_xml": "<manifest>"})["status"] == "rejected"
    assert agent.run({"manifest_xml": '<!DOCTYPE x [<!ENTITY a "b">]><manifest/>'})["status"] == "rejected"


def test_mobile_review_dex_string_triage_redacts_secret(tmp_path):
    import struct
    import zipfile
    from ai_hacking_agent.agents.mobile_review import MobileReviewAgent
    strings = ["setJavaScriptEnabled", "addJavascriptInterface", "api_key=SuperSecretValue12345"]
    data = bytearray(112)
    data[:8] = b"dex\\n035\\x00"
    struct.pack_into("<I", data, 32, 0)
    struct.pack_into("<I", data, 36, 112)
    struct.pack_into("<I", data, 40, 0x12345678)
    struct.pack_into("<I", data, 56, len(strings))
    struct.pack_into("<I", data, 60, 112)
    offsets = []
    for value in strings:
        offsets.append(len(data))
        encoded = value.encode()
        data.append(len(value))
        data.extend(encoded + b"\\x00")
    for offset in offsets:
        data.extend(struct.pack("<I", offset))
    struct.pack_into("<I", data, 32, len(data))
    struct.pack_into("<I", data, 60, 112)
    # The string IDs must precede string data; rebuild a minimal valid DEX layout.
    header = bytearray(112)
    header[:8] = b"dex\\n035\\x00"
    string_ids_off = 112
    string_data_off = string_ids_off + 4 * len(strings)
    string_data = bytearray()
    string_offsets = []
    for value in strings:
        string_offsets.append(string_data_off + len(string_data))
        raw = value.encode()
        string_data.append(len(value))
        string_data.extend(raw + b"\\x00")
    for offset in string_offsets:
        header.extend(struct.pack("<I", offset))
    header.extend(string_data)
    struct.pack_into("<I", header, 32, len(header))
    struct.pack_into("<I", header, 36, 112)
    struct.pack_into("<I", header, 40, 0x12345678)
    struct.pack_into("<I", header, 56, len(strings))
    struct.pack_into("<I", header, 60, string_ids_off)
    apk = tmp_path / "dex.apk"
    manifest = '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="x"><application/></manifest>'
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr("classes.dex", bytes(header))
    result = MobileReviewAgent().run({"apk_path": str(apk)})
    assert result["status"] == "completed"
    rules = {item["rule_id"] for item in result["findings"]}
    assert {"webview-javascript-enabled", "webview-javascript-bridge", "possible-hardcoded-secret"} <= rules
    assert "SuperSecretValue12345" not in str(result["findings"])
