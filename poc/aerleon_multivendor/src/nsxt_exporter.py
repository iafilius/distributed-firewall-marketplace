"""
VMware NSX-T Policy API Exporter
Generates valid NSX-T 3.x/4.x Policy API Security Policy JSON payloads from agnostic policy bundles,
including companion Group and Service object definitions and explicit non-global Applied-To scopes.
Target Endpoint: PATCH /policy/api/v1/infra/domains/default/security-policies/{policy_id}
"""
import json
import re
from collections import OrderedDict
from typing import Any, Dict, List

from models import FirewallPolicyBundle


def _sanitize_nsxt_id(raw: str) -> str:
    sanitized = re.sub(r"[^a-z0-9-]+", "-", raw.lower()).strip("-")
    return sanitized or "unnamed"


class NSXTExporter:
    def __init__(self, bundle: FirewallPolicyBundle):
        self.bundle = bundle

    def _resolve_groups(
        self,
        names: List[str],
        group_registry: "OrderedDict[str, Dict[str, Any]]",
    ) -> List[str]:
        """Resolves network names to NSX-T /infra/domains/default/groups/{id} paths and registers companion Group definitions."""
        resolved: List[str] = []
        for name in names:
            if name.upper() == "ANY" or name in ("0.0.0.0/0", "::/0"):
                return ["ANY"]

            if name in self.bundle.networks:
                net_obj = self.bundle.networks[name]
                if net_obj.cidrs and all(c in ("0.0.0.0/0", "::/0") for c in net_obj.cidrs):
                    return ["ANY"]
                grp_id = _sanitize_nsxt_id(net_obj.name)
                grp_path = f"/infra/domains/default/groups/{grp_id}"
                if grp_id not in group_registry:
                    group_registry[grp_id] = {
                        "resource_type": "Group",
                        "id": grp_id,
                        "display_name": net_obj.name,
                        "description": net_obj.comment,
                        "path": grp_path,
                        "expression": [
                            {
                                "resource_type": "IPAddressExpression",
                                "ip_addresses": list(net_obj.cidrs),
                            }
                        ],
                    }
                if grp_path not in resolved:
                    resolved.append(grp_path)
            else:
                grp_id = _sanitize_nsxt_id(f"ip-{name}")
                grp_path = f"/infra/domains/default/groups/{grp_id}"
                if grp_id not in group_registry:
                    group_registry[grp_id] = {
                        "resource_type": "Group",
                        "id": grp_id,
                        "display_name": name,
                        "description": f"Inline address group for {name}",
                        "path": grp_path,
                        "expression": [
                            {
                                "resource_type": "IPAddressExpression",
                                "ip_addresses": [name],
                            }
                        ],
                    }
                if grp_path not in resolved:
                    resolved.append(grp_path)

        return resolved if resolved else ["ANY"]

    def _resolve_services(
        self,
        service_names: List[str],
        service_registry: "OrderedDict[str, Dict[str, Any]]",
    ) -> List[str]:
        """Maps agnostic service names to /infra/services/{id} paths and registers companion Service definitions."""
        services: List[str] = []
        for svc_name in service_names:
            if svc_name.upper() == "ANY":
                return ["ANY"]

            svc_obj = self.bundle.services.get(svc_name)
            if svc_obj is None:
                raise ValueError(f"Unresolved service '{svc_name}' in NSX-T export")

            proto = svc_obj.protocol.lower()
            if proto == "any":
                return ["ANY"]

            svc_id = _sanitize_nsxt_id(svc_obj.name)
            svc_path = f"/infra/services/{svc_id}"

            if svc_id not in service_registry:
                if proto in ("tcp", "udp"):
                    dest_ports = (
                        [str(svc_obj.port)]
                        if svc_obj.port and svc_obj.port.lower() != "any"
                        else ["1-65535"]
                    )
                    service_entry: Dict[str, Any] = {
                        "resource_type": "L4PortSetServiceEntry",
                        "id": f"{svc_id}-entry",
                        "display_name": svc_obj.name,
                        "l4_protocol": proto.upper(),
                        "destination_ports": dest_ports,
                    }
                elif proto == "icmp":
                    service_entry = {
                        "resource_type": "ICMPTypeServiceEntry",
                        "id": f"{svc_id}-entry",
                        "display_name": svc_obj.name,
                        "protocol": "ICMPv4",
                    }
                else:
                    raise ValueError(f"Unsupported NSX-T protocol '{svc_obj.protocol}'")

                service_registry[svc_id] = {
                    "resource_type": "Service",
                    "id": svc_id,
                    "display_name": svc_obj.name,
                    "description": svc_obj.comment,
                    "path": svc_path,
                    "service_entries": [service_entry],
                }

            if svc_path not in services:
                services.append(svc_path)

        return services if services else ["ANY"]

    def generate_policy_payload(self) -> Dict[str, Any]:
        """Generates the full NSX-T Security Policy JSON payload with companion groups & services."""
        policy_id = _sanitize_nsxt_id(self.bundle.name)
        action_map = {
            "accept": "ALLOW",
            "drop": "DROP",
            "reject": "REJECT",
        }

        group_registry: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        service_registry: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        nsxt_rules: List[Dict[str, Any]] = []

        # Pre-pass: resolve all rules to collect participating policy groups for non-global scope
        resolved_rule_entries = []
        policy_scope_groups: List[str] = []

        for seq_idx, rule in enumerate(self.bundle.rules, 1):
            action_key = rule.action.lower()
            if action_key not in action_map:
                raise ValueError(
                    f"Unsupported NSX-T action {rule.action!r} in rule '{rule.name}'"
                )

            sources = self._resolve_groups(rule.sources, group_registry)
            destinations = self._resolve_groups(rule.destinations, group_registry)
            services = self._resolve_services(rule.services, service_registry)

            rule_scope: List[str] = []
            for grp_path in sources + destinations:
                if grp_path != "ANY":
                    if grp_path not in rule_scope:
                        rule_scope.append(grp_path)
                    if grp_path not in policy_scope_groups:
                        policy_scope_groups.append(grp_path)

            resolved_rule_entries.append(
                (seq_idx, rule, action_map[action_key], sources, destinations, services, rule_scope)
            )

        effective_policy_scope = policy_scope_groups if policy_scope_groups else ["ANY"]

        for seq_idx, rule, nsxt_action, sources, destinations, services, rule_scope in resolved_rule_entries:
            rule_id = _sanitize_nsxt_id(rule.name)
            nsxt_rules.append(
                {
                    "id": rule_id,
                    "display_name": rule.name,
                    "sequence_number": seq_idx * 10,
                    "source_groups": sources,
                    "destination_groups": destinations,
                    "services": services,
                    "scope": rule_scope if rule_scope else effective_policy_scope,
                    "action": nsxt_action,
                    "logged": rule.logging,
                    "direction": "IN_OUT",
                    "ip_protocol": "IPV4_IPV6",
                    "notes": rule.comment,
                }
            )

        payload: Dict[str, Any] = {
            "resource_type": "SecurityPolicy",
            "id": policy_id,
            "display_name": f"DFW Policy - {self.bundle.name}",
            "category": "Application",
            "stateful": True,
            "tcp_strict": True,
            "locked": False,
            "scope": effective_policy_scope,
            "comments": "Automated Policy generated from Agnostic Marketplace State",
            "groups": list(group_registry.values()),
            "services": list(service_registry.values()),
            "rules": nsxt_rules,
        }

        return payload

    def generate_json_string(self, indent: int = 2) -> str:
        """Returns pretty-printed JSON string ready for NSX-T API submission."""
        return json.dumps(self.generate_policy_payload(), indent=indent)
