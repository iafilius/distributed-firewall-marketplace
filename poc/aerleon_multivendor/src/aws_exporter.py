"""
AWS Security Group & AWS Network Firewall Exporter
Generates AWS EC2 Security Group Ingress JSON and AWS Network Firewall 5-Tuple Stateful RuleGroup JSON.
"""
import json
from typing import Dict, Any, List
from models import FirewallPolicyBundle, PolicyRule

class AWSExporter:
    def __init__(self, bundle: FirewallPolicyBundle):
        self.bundle = bundle

    def _resolve_cidrs(self, names: List[str]) -> List[str]:
        """Resolves agnostic object names to raw CIDR strings."""
        cidrs = []
        for name in names:
            if name.upper() == "ANY":
                cidrs.append("0.0.0.0/0")
            elif name in self.bundle.networks:
                cidrs.extend(self.bundle.networks[name].cidrs)
            else:
                cidrs.append(name if "/" in name else f"{name}/32")
        return cidrs

    def generate_security_group_ingress_payload(self, group_id: str = "sg-0123456789abcdef0") -> Dict[str, Any]:
        """Generates AWS EC2 AuthorizeSecurityGroupIngress JSON payload."""
        ip_permissions = []

        for rule in self.bundle.rules:
            if rule.action.lower() != "accept":
                continue

            src_cidrs = self._resolve_cidrs(rule.sources)

            for svc_name in rule.services:
                svc = self.bundle.services.get(svc_name)
                proto = svc.protocol.lower() if svc else "tcp"
                port = int(svc.port) if svc and svc.port and svc.port.isdigit() else -1

                ip_ranges = [{"CidrIp": cidr, "Description": f"{rule.name}: {rule.comment}"[:255]} for cidr in src_cidrs]

                perm: Dict[str, Any] = {
                    "IpProtocol": proto,
                    "IpRanges": ip_ranges
                }
                if port != -1:
                    perm["FromPort"] = port
                    perm["ToPort"] = port

                ip_permissions.append(perm)

        return {
            "GroupId": group_id,
            "Description": f"Automated Ingress Rules for {self.bundle.name}",
            "IpPermissions": ip_permissions
        }

    def generate_network_firewall_rulegroup(self, rule_group_name: str = "AWS-NW-Firewall-Stateful-Rules") -> Dict[str, Any]:
        """Generates AWS Network Firewall Stateful 5-Tuple RuleGroup JSON payload."""
        stateful_rules = []
        sid_counter = 100000

        for rule in self.bundle.rules:
            sid_counter += 1
            action_map = {"accept": "PASS", "drop": "DROP", "reject": "REJECT"}
            action = action_map.get(rule.action.lower(), "PASS")

            src_cidrs = self._resolve_cidrs(rule.sources)
            dst_cidrs = self._resolve_cidrs(rule.destinations)

            for svc_name in rule.services:
                svc = self.bundle.services.get(svc_name)
                proto = svc.protocol.upper() if svc and svc.protocol != "any" else "IP"
                port_str = svc.port if svc and svc.port else "ANY"

                for src in src_cidrs:
                    for dst in dst_cidrs:
                        stateful_rules.append({
                            "Action": action,
                            "Header": {
                                "Protocol": proto,
                                "Source": src,
                                "SourcePort": "ANY",
                                "Direction": "FORWARD",
                                "Destination": dst,
                                "DestinationPort": port_str
                            },
                            "RuleOptions": [
                                {"Keyword": f"sid:{sid_counter}"},
                                {"Keyword": f"msg:\"{rule.name}: {rule.comment}\""}
                            ]
                        })

        return {
            "RuleGroup": {
                "RuleVariables": {},
                "RulesSource": {
                    "StatefulRules": stateful_rules
                }
            },
            "RuleGroupName": rule_group_name,
            "Type": "STATEFUL",
            "Capacity": max(len(stateful_rules) * 10, 100),
            "Description": f"Automated AWS Network Firewall Stateful Policy for {self.bundle.name}"
        }
