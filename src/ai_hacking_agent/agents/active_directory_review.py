"""Privacy-conscious offline review of imported Active Directory posture evidence."""
import hashlib
import json
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent


class ActiveDirectoryReviewAgent(BaseAgent):
    name = "active-directory-review"
    description = "Reviews normalized AD users, computers, domain policy and GPO exports offline."
    MAX_BYTES = 2_000_000

    @staticmethod
    def _label(value: Any) -> str:
        raw = str(value or "unknown").encode("utf-8", errors="replace")
        return "principal-" + hashlib.sha256(raw).hexdigest()[:10]

    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        data = task.get("data")
        if isinstance(data, str):
            if len(data.encode("utf-8")) > self.MAX_BYTES:
                return {"status": "rejected", "reason": "AD evidence exceeds 2 MB."}
            try:
                data = json.loads(data)
            except json.JSONDecodeError:
                return {"status": "rejected", "reason": "AD evidence must be valid JSON."}
        if not isinstance(data, dict):
            return {"status": "rejected", "reason": "Provide an AD posture JSON object."}
        try:
            if len(json.dumps(data, ensure_ascii=True).encode("utf-8")) > self.MAX_BYTES:
                return {"status": "rejected", "reason": "AD evidence exceeds 2 MB."}
        except (TypeError, ValueError):
            return {"status": "rejected", "reason": "AD evidence must be JSON-serializable."}
        findings = []

        def add(rule, title, severity, description, evidence):
            if len(findings) < 500:
                findings.append({"rule_id": rule, "title": title, "severity": severity,
                    "description": description, "evidence": evidence[:180]})

        users = data.get("users", [])
        if isinstance(users, list):
            for user in users[:5000]:
                if not isinstance(user, dict):
                    continue
                ident = self._label(user.get("object_guid") or user.get("sid") or user.get("sam_account_name"))
                if user.get("enabled") is True and user.get("unconstrained_delegation") is True:
                    add("ad-unconstrained-delegation", "Enabled account has unconstrained delegation", "critical",
                        "Review delegation necessity and privileged exposure.", ident)
                if user.get("enabled") is True and user.get("spn") and user.get("preauth_required") is False:
                    add("ad-spn-no-preauth", "SPN account does not require Kerberos pre-authentication", "high",
                        "Review account configuration; no ticket or hash is requested.", ident)
                if user.get("enabled") is True and user.get("password_never_expires") is True:
                    add("ad-password-never-expires", "Enabled account password never expires", "medium",
                        "Use managed rotation or an approved service-account policy.", ident)
                if user.get("enabled") is True and user.get("reversible_encryption") is True:
                    add("ad-reversible-password-storage", "Reversible password storage enabled", "critical",
                        "Disable reversible password storage and rotate affected credentials.", ident)
                if user.get("enabled") is True and user.get("privileged") is True and user.get("mfa_enabled") is False:
                    add("ad-privileged-no-mfa", "Privileged account has no MFA evidence", "high",
                        "Require phishing-resistant MFA for privileged access.", ident)
                if user.get("enabled") is True and isinstance(user.get("stale_days"), int) and user["stale_days"] >= 90:
                    add("ad-stale-enabled-account", "Enabled account appears stale", "medium",
                        "Confirm ownership and disable or review unused accounts.", ident)
                if user.get("admin_count") == 1 and user.get("protected_group_member") is False:
                    add("ad-admincount-orphan", "AdminCount set without protected-group membership", "low",
                        "Review historical privileged membership and ACL protection.", ident)
        computers = data.get("computers", [])
        if isinstance(computers, list):
            for computer in computers[:5000]:
                if not isinstance(computer, dict):
                    continue
                ident = self._label(computer.get("object_guid") or computer.get("sid") or computer.get("hostname"))
                if computer.get("unconstrained_delegation") is True:
                    add("ad-computer-unconstrained-delegation", "Computer has unconstrained delegation", "critical",
                        "Review whether this host must be trusted for delegation.", ident)
                if computer.get("laps_managed") is False:
                    add("ad-laps-missing", "Computer has no LAPS management evidence", "medium",
                        "Deploy Windows LAPS and verify unique local administrator passwords.", ident)
                if computer.get("smb_signing_required") is False:
                    add("ad-smb-signing-disabled", "SMB signing is not required", "medium",
                        "Require SMB signing where compatible to reduce relay risk.", ident)
                if isinstance(computer.get("stale_days"), int) and computer["stale_days"] >= 180:
                    add("ad-stale-computer", "Computer account appears stale", "low",
                        "Validate inventory ownership and disable retired objects.", ident)
        policy = data.get("domain_policy", {})
        if isinstance(policy, dict):
            if policy.get("ldap_signing_required") is False:
                add("ad-ldap-signing-disabled", "LDAP signing is not required", "high",
                    "Require LDAP signing and assess client compatibility.", "domain-policy")
            if policy.get("ldap_channel_binding") in ("never", "disabled", False):
                add("ad-ldap-channel-binding-disabled", "LDAP channel binding disabled", "medium",
                    "Enable channel binding where supported and validate clients.", "domain-policy")
            length = policy.get("minimum_password_length")
            if isinstance(length, int) and length < 12:
                add("ad-weak-password-length", "Domain minimum password length is below 12", "medium",
                    "Adopt a modern password and authentication policy.", "domain-policy")
            if policy.get("lockout_threshold") == 0:
                add("ad-no-account-lockout", "No account lockout threshold configured", "medium",
                    "Use smart lockout or a carefully tuned lockout policy.", "domain-policy")
            if policy.get("legacy_lm_hashes_enabled") is True:
                add("ad-lm-hashes-enabled", "Legacy LM hash compatibility enabled", "high",
                    "Disable LM hash storage and rotate affected credentials.", "domain-policy")
        gpos = data.get("gpos", [])
        if isinstance(gpos, list):
            for index, gpo in enumerate(gpos[:1000]):
                if isinstance(gpo, dict) and gpo.get("sysvol_writable_by_authenticated_users") is True:
                    add("ad-gpo-sysvol-writable", "GPO content writable by authenticated users", "high",
                        "Restrict SYSVOL/GPO write permissions to authorized administrators.", f"gpo-index-{index}")
        return {"status": "completed", "findings": findings, "network_activity": False,
            "privacy": "Identity fields are hashed; raw names, DNs and email addresses are not returned.",
            "limitations": ["Offline imported-evidence review only; no LDAP/SMB bind or domain enumeration.",
                "Normalized JSON is required; absent fields mean unknown, not secure.",
                "Kerberos metadata triage only; no ticket requests, cracking or hash extraction.",
                "Validate ACL inheritance, policy precedence and exceptions manually."]}
