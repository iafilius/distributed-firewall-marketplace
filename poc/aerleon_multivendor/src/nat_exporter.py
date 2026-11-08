"""
NAT Configuration Exporter for Multi-Vendor Firewalls
Generates Check Point mgmt_cli NAT rules and VMware NSX-T Gateway NAT API JSON payloads.
"""
import json
from typing import Dict, Any, List
from models import FirewallPolicyBundle, NatRule

class NatExporter:
    def __init__(self, bundle: FirewallPolicyBundle):
        self.bundle = bundle

    def generate_checkpoint_nat_script(self, package_name: str = "standard") -> str:
        """Generates Check Point mgmt_cli commands to provision NAT rules."""
        lines: List[str] = [
            "#!/usr/bin/env bash",
            "# ===================================================================",
            "# Check Point R80/R81 mgmt_cli Automated NAT Rule Provisioning Script",
            f"# Generated for Package: {package_name}",
            "# ===================================================================",
            "set -euo pipefail",
            "",
            "echo '>>> [Check Point NAT] Starting NAT Rulebase Provisioning...'",
            ""
        ]

        for idx, rule in enumerate(self.bundle.nat_rules, 1):
            rule_name = rule.name

            if rule.nat_type.upper() == "STATIC_1TO1":
                # Check Point 1:1 Static NAT Rule
                int_ip = rule.internal_ip.replace("/32", "") if rule.internal_ip else "Any"
                ext_ip = rule.external_ip.replace("/32", "") if rule.external_ip else "Any"
                lines.append(f"# NAT Rule {idx}: 1:1 Static NAT for {rule_name}")
                lines.append(
                    f"mgmt_cli -r true add nat-rule package \"{package_name}\" position \"bottom\" "
                    f"name \"{rule_name}\" "
                    f"original-source \"{int_ip}\" original-destination \"Any\" original-service \"Any\" "
                    f"translated-source \"{ext_ip}\" translated-destination \"Original\" translated-service \"Original\" "
                    f"comments \"{rule.comment}\" --format json"
                )
            elif rule.nat_type.upper() == "DNAT":
                # Inbound Destination NAT / Port Forwarding
                orig_dst = rule.original_destination.replace("/32", "")
                trans_dst = rule.translated_destination.replace("/32", "")
                orig_svc = rule.original_service
                trans_svc = rule.translated_service

                lines.append(f"# NAT Rule {idx}: DNAT Inbound Port Translation for {rule_name}")
                lines.append(
                    f"mgmt_cli -r true add nat-rule package \"{package_name}\" position \"bottom\" "
                    f"name \"{rule_name}\" "
                    f"original-source \"Any\" original-destination \"{orig_dst}\" original-service \"{orig_svc}\" "
                    f"translated-source \"Original\" translated-destination \"{trans_dst}\" translated-service \"{trans_svc}\" "
                    f"comments \"{rule.comment}\" --format json"
                )
            elif rule.nat_type.upper() == "SNAT":
                # Outbound Egress Source Hide NAT / Static SNAT
                orig_src = rule.original_source
                dst = rule.original_destination
                trans_src = rule.translated_source.replace("/32", "")

                lines.append(f"# NAT Rule {idx}: SNAT Egress Masquerade for {rule_name}")
                lines.append(
                    f"mgmt_cli -r true add nat-rule package \"{package_name}\" position \"bottom\" "
                    f"name \"{rule_name}\" "
                    f"original-source \"{orig_src}\" original-destination \"{dst}\" original-service \"Any\" "
                    f"translated-source \"{trans_src}\" translated-destination \"Original\" translated-service \"Original\" "
                    f"comments \"{rule.comment}\" --format json"
                )

        lines.append("")
        lines.append("echo '>>> [Check Point NAT] Publishing NAT session changes...'")
        lines.append("mgmt_cli -r true publish --format json")
        lines.append("echo '>>> [Check Point NAT] Provisioning Complete!'")

        return "\n".join(lines)

    def generate_nsxt_gateway_nat_json(self, tier0_id: str = "T0-GW-PROD") -> Dict[str, Any]:
        """Generates NSX-T Tier-0 Gateway NAT Policy API JSON payload."""
        nsxt_nat_rules = []

        for seq_idx, rule in enumerate(self.bundle.nat_rules, 1):
            rule_id = rule.name.lower().replace("_", "-")

            if rule.nat_type.upper() == "DNAT":
                orig_dst = rule.original_destination.replace("/32", "")
                trans_dst = rule.translated_destination.replace("/32", "")
                
                rule_entry = {
                    "resource_type": "PolicyNatRule",
                    "id": rule_id,
                    "display_name": rule.name,
                    "sequence_number": seq_idx * 10,
                    "action": "DNAT",
                    "match_destination_network": orig_dst,
                    "translated_network": trans_dst,
                    "enabled": True,
                    "logging": True,
                    "comments": rule.comment
                }
                if rule.translated_service and rule.translated_service != "ORIGINAL":
                    rule_entry["translated_ports"] = rule.translated_service

                nsxt_nat_rules.append(rule_entry)

            elif rule.nat_type.upper() == "SNAT":
                orig_src = rule.original_source
                dst_net = rule.original_destination
                trans_src = rule.translated_source.replace("/32", "")

                rule_entry = {
                    "resource_type": "PolicyNatRule",
                    "id": rule_id,
                    "display_name": rule.name,
                    "sequence_number": seq_idx * 10,
                    "action": "SNAT",
                    "match_source_network": orig_src,
                    "match_destination_network": dst_net,
                    "translated_network": trans_src,
                    "enabled": True,
                    "logging": True,
                    "comments": rule.comment
                }
                nsxt_nat_rules.append(rule_entry)

            elif rule.nat_type.upper() == "STATIC_1TO1":
                int_ip = rule.internal_ip.replace("/32", "") if rule.internal_ip else ""
                ext_ip = rule.external_ip.replace("/32", "") if rule.external_ip else ""

                rule_entry = {
                    "resource_type": "PolicyNatRule",
                    "id": rule_id,
                    "display_name": rule.name,
                    "sequence_number": seq_idx * 10,
                    "action": "REFLEXIVE", # NSX-T Reflexive / 1:1 2-way NAT
                    "match_source_network": int_ip,
                    "translated_network": ext_ip,
                    "enabled": True,
                    "logging": True,
                    "comments": rule.comment
                }
                nsxt_nat_rules.append(rule_entry)

        payload = {
            "resource_type": "NatRulesListResult",
            "tier0_gateway": tier0_id,
            "nat_rules": nsxt_nat_rules
        }

        return payload

    def generate_nsxt_json_string(self, tier0_id: str = "T0-GW-PROD", indent: int = 2) -> str:
        """Returns pretty-printed JSON string ready for NSX-T NAT API submission."""
        return json.dumps(self.generate_nsxt_gateway_nat_json(tier0_id), indent=indent)
