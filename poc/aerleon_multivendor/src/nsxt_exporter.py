"""
VMware NSX-T Policy API Exporter
Generates valid NSX-T 3.x/4.x Policy API Security Policy JSON payloads from agnostic policy bundles.
Target Endpoint: PATCH /policy/api/v1/infra/domains/default/security-policies/{policy_id}
"""
import json
from typing import Dict, Any, List
from models import FirewallPolicyBundle

class NSXTExporter:
    def __init__(self, bundle: FirewallPolicyBundle):
        self.bundle = bundle

    def _resolve_ip_groups(self, names: List[str]) -> List[str]:
        """Resolves agnostic object names to CIDRs/IPs for NSX-T raw rule entries."""
        resolved = []
        for name in names:
            if name.upper() == "ANY":
                resolved.append("ANY")
            elif name in self.bundle.networks:
                # Add all CIDRs associated with this network object
                resolved.extend(self.bundle.networks[name].cidrs)
            else:
                # Direct IP or unresolved name
                resolved.append(name)
        return resolved

    def _resolve_service_entries(self, service_names: List[str]) -> List[str]:
        """Maps agnostic service names to NSX-T standard service paths or L4 specifications."""
        services = []
        for svc_name in service_names:
            if svc_name.upper() == "ANY":
                services.append("ANY")
            elif svc_name in self.bundle.services:
                svc_obj = self.bundle.services[svc_name]
                # Format as NSX-T standard service or custom port path
                if svc_obj.port:
                    services.append(f"/policy/api/v1/infra/services/{svc_obj.name}")
                else:
                    services.append(f"/policy/api/v1/infra/services/{svc_obj.protocol.upper()}-ANY")
            else:
                services.append(f"/policy/api/v1/infra/services/{svc_name}")
        return services

    def generate_policy_payload(self) -> Dict[str, Any]:
        """Generates the full NSX-T Security Policy JSON payload."""
        policy_id = self.bundle.name.lower().replace("_", "-")
        
        nsxt_rules = []
        for seq_idx, rule in enumerate(self.bundle.rules, 1):
            rule_id = rule.name.lower().replace("_", "-")
            action_map = {
                "accept": "ALLOW",
                "drop": "DROP",
                "reject": "REJECT"
            }

            sources = self._resolve_ip_groups(rule.sources)
            destinations = self._resolve_ip_groups(rule.destinations)
            services = self._resolve_service_entries(rule.services)

            nsxt_rule = {
                "id": rule_id,
                "display_name": rule.name,
                "sequence_number": seq_idx * 10,
                "source_groups": sources if sources != ["ANY"] else ["ANY"],
                "destination_groups": destinations if destinations != ["ANY"] else ["ANY"],
                "services": services if services != ["ANY"] else ["ANY"],
                "action": action_map.get(rule.action.lower(), "ALLOW"),
                "logged": rule.logging,
                "direction": "IN_OUT",
                "ip_protocol": "IPV4_IPV6",
                "notes": rule.comment
            }
            nsxt_rules.append(nsxt_rule)

        payload = {
            "resource_type": "SecurityPolicy",
            "id": policy_id,
            "display_name": f"DFW Policy - {self.bundle.name}",
            "category": "Application",
            "stateful": True,
            "tcp_strict": True,
            "locked": False,
            "comments": "Automated Policy generated from Agnostic Marketplace State",
            "rules": nsxt_rules
        }

        return payload

    def generate_json_string(self, indent: int = 2) -> str:
        """Returns pretty-printed JSON string ready for NSX-T API submission."""
        return json.dumps(self.generate_policy_payload(), indent=indent)
