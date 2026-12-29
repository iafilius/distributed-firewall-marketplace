"""
Azure NSG & Azure Firewall Policy Exporter
Generates Azure Network Security Group (NSG) SecurityRules JSON and Azure Firewall Policy RuleCollectionGroup JSON.
"""
import ipaddress
from collections import OrderedDict
from typing import Any, Dict, List, Optional

from models import FirewallPolicyBundle

MAX_AZURE_NSG_PRIORITY = 4096


class AzureExporter:
    def __init__(self, bundle: FirewallPolicyBundle):
        self.bundle = bundle

    def _resolve_cidrs(self, names: List[str]) -> List[str]:
        """Resolves agnostic object names to Azure CIDR strings or '*' wildcard."""
        cidrs: List[str] = []
        for name in names:
            if name.upper() == "ANY" or name in ("0.0.0.0/0", "::/0"):
                return ["*"]
            if name in self.bundle.networks:
                for c in self.bundle.networks[name].cidrs:
                    if c in ("0.0.0.0/0", "::/0"):
                        return ["*"]
                    if c not in cidrs:
                        cidrs.append(c)
            else:
                cidr = name if "/" in name else f"{name}/{ipaddress.ip_address(name).max_prefixlen}"
                if cidr not in cidrs:
                    cidrs.append(cidr)
        return cidrs if cidrs else ["*"]

    @staticmethod
    def _is_cidr_local(cidr: str, local_nets: List[Any]) -> bool:
        if cidr == "*":
            return False
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return False
        for local_net in local_nets:
            if net.version == local_net.version and net.subnet_of(local_net):
                return True
        return False

    def _group_services_by_nsg_protocol(self, service_names: List[str]) -> "OrderedDict[str, List[str]]":
        """Groups rule services by normalized Azure NSG protocol so mixed protocols never collide."""
        proto_map = {
            "tcp": "Tcp",
            "udp": "Udp",
            "icmp": "Icmp",
            "any": "*",
        }
        grouped: "OrderedDict[str, List[str]]" = OrderedDict()

        for svc_name in service_names:
            if svc_name.upper() == "ANY":
                grouped["*"] = ["*"]
                continue

            svc = self.bundle.services.get(svc_name)
            if svc is None:
                raise ValueError(f"Unresolved service '{svc_name}' in Azure NSG export")

            proto_key = svc.protocol.lower()
            if proto_key not in proto_map:
                raise ValueError(f"Unsupported Azure NSG protocol '{svc.protocol}'")
            az_proto = proto_map[proto_key]

            if az_proto in ("*", "Icmp") or not svc.port or svc.port.lower() == "any":
                port_val = "*"
            else:
                port_val = str(svc.port)

            ports = grouped.setdefault(az_proto, [])
            if port_val == "*":
                grouped[az_proto] = ["*"]
            elif "*" not in ports and port_val not in ports:
                ports.append(port_val)

        if not grouped:
            grouped["*"] = ["*"]
        return grouped

    def generate_nsg_security_rules_payload(
        self, local_cidrs: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """Generates Azure ARM/REST Network Security Group (NSG) securityRules payload."""
        security_rules: List[Dict[str, Any]] = []
        priority = 100
        action_map = {"accept": "Allow", "drop": "Deny", "reject": "Deny"}

        local_nets = (
            [ipaddress.ip_network(c, strict=False) for c in local_cidrs]
            if local_cidrs
            else []
        )

        for rule in self.bundle.rules:
            action_key = rule.action.lower()
            if action_key not in action_map:
                raise ValueError(f"Unsupported Azure NSG action {rule.action!r} in rule '{rule.name}'")
            access = action_map[action_key]

            src_cidrs = self._resolve_cidrs(rule.sources)
            dst_cidrs = self._resolve_cidrs(rule.destinations)
            grouped_services = self._group_services_by_nsg_protocol(rule.services)

            if local_nets:
                src_is_local = any(self._is_cidr_local(c, local_nets) for c in src_cidrs)
                dst_is_local = any(self._is_cidr_local(c, local_nets) for c in dst_cidrs)
                if src_is_local and not dst_is_local:
                    directions = ["Outbound"]
                elif dst_is_local and not src_is_local:
                    directions = ["Inbound"]
                elif src_is_local and dst_is_local:
                    directions = ["Inbound"]
                else:
                    # Global wildcard (e.g. default-deny-all) applies to both Inbound & Outbound
                    directions = ["Inbound", "Outbound"]
            else:
                directions = ["Inbound"]

            multi_proto = len(grouped_services) > 1
            multi_dir = len(directions) > 1

            for direction in directions:
                for proto, ports in grouped_services.items():
                    priority += 10
                    if priority > MAX_AZURE_NSG_PRIORITY:
                        raise ValueError(
                            f"Azure NSG priority {priority} exceeds maximum allowed {MAX_AZURE_NSG_PRIORITY}"
                        )

                    suffix_parts: List[str] = []
                    if multi_proto:
                        suffix_parts.append("any" if proto == "*" else proto.lower())
                    if multi_dir:
                        suffix_parts.append(direction.lower())
                    rule_name = f"{rule.name}-{'-'.join(suffix_parts)}" if suffix_parts else rule.name

                    props: Dict[str, Any] = {
                        "protocol": proto,
                        "sourcePortRange": "*",
                        "access": access,
                        "priority": priority,
                        "direction": direction,
                        "description": rule.comment,
                    }

                    if src_cidrs == ["*"]:
                        props["sourceAddressPrefix"] = "*"
                    else:
                        props["sourceAddressPrefixes"] = src_cidrs

                    if dst_cidrs == ["*"]:
                        props["destinationAddressPrefix"] = "*"
                    else:
                        props["destinationAddressPrefixes"] = dst_cidrs

                    if ports == ["*"]:
                        props["destinationPortRange"] = "*"
                    else:
                        props["destinationPortRanges"] = ports

                    security_rules.append({"name": rule_name, "properties": props})

        return {
            "type": "Microsoft.Network/networkSecurityGroups",
            "name": f"nsg-{self.bundle.name.lower().replace('_', '-')}",
            "properties": {
                "securityRules": security_rules,
            },
        }

    def generate_azure_firewall_policy_payload(self) -> Dict[str, Any]:
        """
        Generates Azure Firewall Policy Rule Collection Group JSON payload.
        Emits a higher-priority Deny FirewallPolicyFilterRuleCollection (priority 500)
        for drop/reject rules alongside the Allow collection (priority 1000) so explicit
        denies are never silently dropped.
        """
        allow_rules: List[Dict[str, Any]] = []
        deny_rules: List[Dict[str, Any]] = []

        for rule in self.bundle.rules:
            action_key = rule.action.lower()
            if action_key == "accept":
                target_list = allow_rules
            elif action_key in ("drop", "reject"):
                target_list = deny_rules
            else:
                raise ValueError(
                    f"Unsupported Azure Firewall action {rule.action!r} in rule '{rule.name}'"
                )

            src_cidrs = self._resolve_cidrs(rule.sources)
            dst_cidrs = self._resolve_cidrs(rule.destinations)
            multi_svc = len(rule.services) > 1

            for svc_name in rule.services:
                if svc_name.upper() == "ANY":
                    ip_protocols = ["Any"]
                    port_list = ["*"]
                else:
                    svc = self.bundle.services.get(svc_name)
                    if svc is None:
                        raise ValueError(
                            f"Unresolved service '{svc_name}' in Azure Firewall export"
                        )
                    proto_raw = svc.protocol.lower()
                    if proto_raw == "any":
                        ip_protocols = ["Any"]
                        port_list = ["*"]
                    elif proto_raw == "icmp":
                        ip_protocols = ["ICMP"]
                        port_list = ["*"]
                    elif proto_raw in ("tcp", "udp"):
                        ip_protocols = [proto_raw.upper()]
                        port_list = (
                            [str(svc.port)]
                            if svc.port and svc.port.lower() != "any"
                            else ["*"]
                        )
                    else:
                        raise ValueError(
                            f"Unsupported Azure Firewall protocol '{svc.protocol}'"
                        )

                rule_name = f"{rule.name}-{svc_name}" if multi_svc else rule.name
                target_list.append(
                    {
                        "ruleType": "NetworkRule",
                        "name": rule_name,
                        "ipProtocols": ip_protocols,
                        "sourceAddresses": src_cidrs,
                        "destinationAddresses": dst_cidrs,
                        "destinationPorts": port_list,
                        "description": rule.comment,
                    }
                )

        rule_collections: List[Dict[str, Any]] = []
        if deny_rules:
            rule_collections.append(
                {
                    "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
                    "name": f"RCG-DENY-{self.bundle.name}",
                    "priority": 500,
                    "action": {"type": "Deny"},
                    "rules": deny_rules,
                }
            )
        rule_collections.append(
            {
                "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
                "name": f"RCG-{self.bundle.name}",
                "priority": 1000,
                "action": {"type": "Allow"},
                "rules": allow_rules,
            }
        )

        return {
            "type": "Microsoft.Network/firewallPolicies/ruleCollectionGroups",
            "name": "DefaultNetworkRuleCollectionGroup",
            "properties": {
                "priority": 200,
                "ruleCollections": rule_collections,
            },
        }
