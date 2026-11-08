"""
Azure NSG & Azure Firewall Policy Exporter
Generates Azure Network Security Group (NSG) SecurityRules JSON and Azure Firewall Policy RuleCollectionGroup JSON.
"""
import json
from typing import Dict, Any, List
from models import FirewallPolicyBundle, PolicyRule

class AzureExporter:
    def __init__(self, bundle: FirewallPolicyBundle):
        self.bundle = bundle

    def _resolve_cidrs(self, names: List[str]) -> List[str]:
        """Resolves agnostic object names to raw CIDR strings."""
        cidrs = []
        for name in names:
            if name.upper() == "ANY":
                cidrs.append("*")
            elif name in self.bundle.networks:
                cidrs.extend(self.bundle.networks[name].cidrs)
            else:
                cidrs.append(name if "/" in name else f"{name}/32")
        return cidrs

    def generate_nsg_security_rules_payload(self) -> Dict[str, Any]:
        """Generates Azure ARM/REST Network Security Group (NSG) securityRules payload."""
        security_rules = []
        priority = 100

        for rule in self.bundle.rules:
            priority += 10
            access = "Allow" if rule.action.lower() == "accept" else "Deny"
            src_cidrs = self._resolve_cidrs(rule.sources)
            dst_cidrs = self._resolve_cidrs(rule.destinations)

            ports = []
            proto = "Tcp"
            for svc_name in rule.services:
                if svc_name.upper() == "ANY":
                    ports.append("*")
                    proto = "*"
                elif svc_name in self.bundle.services:
                    svc = self.bundle.services[svc_name]
                    proto = svc.protocol.capitalize()
                    ports.append(svc.port if svc.port and svc.port.lower() != "any" else "*")
                else:
                    ports.append("*")

            rule_entry = {
                "name": rule.name,
                "properties": {
                    "protocol": proto,
                    "sourceAddressPrefixes": src_cidrs,
                    "destinationAddressPrefixes": dst_cidrs,
                    "sourcePortRange": "*",
                    "destinationPortRanges": ports if ports else ["*"],
                    "access": access,
                    "priority": priority,
                    "direction": "Inbound",
                    "description": rule.comment
                }
            }
            security_rules.append(rule_entry)

        return {
            "type": "Microsoft.Network/networkSecurityGroups",
            "name": f"nsg-{self.bundle.name.lower().replace('_', '-')}",
            "properties": {
                "securityRules": security_rules
            }
        }

    def generate_azure_firewall_policy_payload(self) -> Dict[str, Any]:
        """Generates Azure Firewall Policy Rule Collection Group JSON payload."""
        network_rules = []

        for rule in self.bundle.rules:
            if rule.action.lower() != "accept":
                continue

            src_cidrs = self._resolve_cidrs(rule.sources)
            dst_cidrs = self._resolve_cidrs(rule.destinations)

            for svc_name in rule.services:
                svc = self.bundle.services.get(svc_name)
                proto = [svc.protocol.upper()] if svc and svc.protocol != "any" else ["TCP", "UDP"]
                port_list = [svc.port] if svc and svc.port and svc.port.lower() != "any" else ["*"]

                network_rules.append({
                    "ruleType": "NetworkRule",
                    "name": rule.name,
                    "ipProtocols": proto,
                    "sourceAddresses": src_cidrs,
                    "destinationAddresses": dst_cidrs,
                    "destinationPorts": port_list,
                    "description": rule.comment
                })

        return {
            "type": "Microsoft.Network/firewallPolicies/ruleCollectionGroups",
            "name": "DefaultNetworkRuleCollectionGroup",
            "properties": {
                "priority": 200,
                "ruleCollections": [
                    {
                        "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
                        "name": f"RCG-{self.bundle.name}",
                        "priority": 1000,
                        "action": {
                            "type": "Allow"
                        },
                        "rules": network_rules
                    }
                ]
            }
        }
