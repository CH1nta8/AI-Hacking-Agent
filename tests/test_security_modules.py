import json
from ai_hacking_agent.agents.cloud_review import CloudConfigReviewAgent
from ai_hacking_agent.agents.active_directory_review import ActiveDirectoryReviewAgent
from ai_hacking_agent.agents.wireless_review import WirelessSecurityReviewAgent


def rule_ids(result):
    return {item["rule_id"] for item in result["findings"]}


def test_cloud_text_review_detects_public_ingress_and_encryption():
    result = CloudConfigReviewAgent().run({"content": 'cidr_blocks = ["0.0.0.0/0"]\nencrypted = false'})
    assert result["status"] == "completed"
    assert {"public-ingress", "encryption-disabled"} <= rule_ids(result)
    assert result["network_activity"] is False


def test_cloud_imported_posture_json_detects_public_resources():
    result = CloudConfigReviewAgent().run({"posture": {"resources": [
        {"type": "aws_s3_bucket", "configuration": {"public": True}},
        {"type": "security_group", "configuration": {"ingress_cidr": "0.0.0.0/0"}},
        {"type": "iam_policy", "configuration": {"wildcard_actions": True}},
    ]}})
    assert {"cloud-storage-public", "cloud-firewall-public", "cloud-iam-wildcard"} <= rule_ids(result)


def test_cloud_rejects_oversized_input():
    assert CloudConfigReviewAgent().run({"content": "x" * 2_000_001})["status"] == "rejected"


def test_ad_review_detects_risky_settings_and_redacts_identity():
    result = ActiveDirectoryReviewAgent().run({"data": {
        "users": [{"sam_account_name": "alice@example.test", "enabled": True,
                   "unconstrained_delegation": True, "privileged": True, "mfa_enabled": False}],
        "computers": [{"hostname": "DC01", "laps_managed": False, "smb_signing_required": False}],
        "domain_policy": {"ldap_signing_required": False, "minimum_password_length": 8},
    }})
    assert {"ad-unconstrained-delegation", "ad-privileged-no-mfa", "ad-laps-missing",
            "ad-smb-signing-disabled", "ad-ldap-signing-disabled", "ad-weak-password-length"} <= rule_ids(result)
    assert "alice@example.test" not in json.dumps(result)
    assert result["network_activity"] is False


def test_ad_missing_fields_are_unknown_and_invalid_json_rejected():
    agent = ActiveDirectoryReviewAgent()
    assert agent.run({"data": {"users": [{}]}})["findings"] == []
    assert agent.run({"data": "not-json"})["status"] == "rejected"


def test_ad_rejects_oversized_input():
    assert ActiveDirectoryReviewAgent().run({"data": " " * 2_000_001})["status"] == "rejected"


def test_wireless_detects_open_wep_tkip_wps_and_pmf():
    result = WirelessSecurityReviewAgent().run({"data": {"networks": [
        {"security": "open"}, {"cipher": "WEP"}, {"cipher": "TKIP"},
        {"wps_enabled": True}, {"pmf": "disabled"},
    ]}})
    assert {"wifi-open-network", "wifi-wep", "wifi-tkip", "wifi-wps-enabled",
            "wifi-pmf-not-required"} <= rule_ids(result)
    assert result["network_activity"] is False


def test_wireless_supplicant_review_does_not_echo_key_material():
    result = WirelessSecurityReviewAgent().run({"content":
        'network={\n key_mgmt=NONE\n wep_key0="supersecret"\n pairwise=TKIP\n}'})
    assert {"wifi-open-network", "wifi-wep", "wifi-tkip"} <= rule_ids(result)
    assert "supersecret" not in json.dumps(result)


def test_wireless_rejects_oversized_input():
    assert WirelessSecurityReviewAgent().run({"content": "x" * 1_000_001})["status"] == "rejected"
