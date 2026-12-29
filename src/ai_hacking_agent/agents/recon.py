"""Passive inventory intelligence from user-supplied asset names; no network traffic."""
from __future__ import annotations
import ipaddress
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent
from ai_hacking_agent.policy.scope import normalize_host

class PassiveReconAgent(BaseAgent):
    name = "passive-recon"
    description = "Normalizes, classifies and relates a user-supplied asset inventory without network requests."
    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict): return {"status":"rejected","reason":"task must be an object"}
        raw=task.get("assets",[])
        if not isinstance(raw,list) or len(raw)>5000: return {"status":"rejected","reason":"assets must be a list containing at most 5000 entries"}
        assets=[]; rejected=[]; seen=set()
        for item in raw:
            if not isinstance(item,str) or len(item)>2048:
                rejected.append("[invalid asset entry]"); continue
            try:
                host=normalize_host(item)
                if host in seen: continue
                seen.add(host)
                try:
                    ip=ipaddress.ip_address(host)
                    kind="ipv4" if ip.version==4 else "ipv6"
                except ValueError:
                    kind="domain"
                labels=host.split(".")
                role="root-domain" if kind=="domain" and len(labels)<=2 else ("subdomain" if kind=="domain" else "ip-address")
                service_hints=[]
                if kind=="domain":
                    first=labels[0].lower()
                    if first in {"api","graphql","rest"}: service_hints.append("api-surface")
                    if first in {"dev","test","stage","staging","uat","qa"}: service_hints.append("non-production-name")
                    if first in {"admin","manage","portal","dashboard"}: service_hints.append("administrative-surface")
                    if first in {"vpn","remote","gateway","bastion"}: service_hints.append("remote-access-surface")
                assets.append({"asset":host,"type":kind,"role":role,"labels":labels if kind=="domain" else [],
                               "service_hints":service_hints,"parent_candidate":".".join(labels[-2:]) if kind=="domain" and len(labels)>2 else None})
            except ValueError: rejected.append(item[:200])
        domains=[x for x in assets if x["type"]=="domain"]
        return {"status":"completed","mode":"offline-inventory-intelligence","assets":assets,"rejected":rejected,
                "summary":{"total":len(assets),"domains":len(domains),"ip_addresses":len(assets)-len(domains),
                           "subdomains":sum(x["role"]=="subdomain" for x in domains),
                           "service_hints":sum(bool(x["service_hints"]) for x in domains)},
                "network_activity":False,
                "limitations":["Classification is based only on supplied names; DNS, CT logs, WHOIS and external OSINT were not queried.",
                               "Parent candidates are lexical hints, not verified domain ownership."]}
