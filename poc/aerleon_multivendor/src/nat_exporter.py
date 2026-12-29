"""
NAT Configuration Exporter for Multi-Vendor Firewalls
Generates Check Point mgmt_cli NAT rules and VMware NSX-T Gateway NAT Policy API JSON payloads.
"""
import json
import re
import shlex
from typing import Any, Dict, List, Optional

from models import FirewallPolicyBundle


def _clean_text(value: Optional[str]) -> str:
    if value is None:
        return ""
    return value.replace("\x00", "").replace("\r", " ").replace("\n", " ").strip()


def _q(value: Optional[str]) -> str:
    return shlex.quote(_clean_text(value))


def _sanitize_nsxt_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", raw.lower()).strip("-")
    return cleaned or "unnamed"


def _strip_host_mask(value: Optional[str]) -> str:
    if not value:
        return ""
    return value[:-3] if value.endswith("/32") else value


def _cp_value(value: Optional[str], default: str) -> str:
    if not value:
        return default
    upper = value.upper()
    if upper == "ANY":
        return "Any"
    if upper == "ORIGINAL":
        return "Original"
    return _strip_host_mask(value)


class NatExporter:
    def __init__(self, bundle: FirewallPolicyBundle):
        self.bundle = bundle

    def generate_checkpoint_nat_script(self, package_name: str = "standard") -> str:
        """Generates Check Point mgmt_cli commands to provision NAT rules safely quoted for Bash."""
        safe_pkg = _clean_text(package_name)
        lines: List[str] = [
            "#!/usr/bin/env bash",
            "# ===================================================================",
            "# Check Point R80/R81 mgmt_cli Automated NAT Rule Provisioning Script",
            f"# Generated for Package: {safe_pkg}",
            "# ===================================================================",
            "set -euo pipefail",
            "",
            "echo '>>> [Check Point NAT] Starting NAT Rulebase Provisioning...'",
            "",
        ]

        for idx, rule in enumerate(self.bundle.nat_rules, 1):
            nat_type = (rule.nat_type or "").upper()
            safe_name = _clean_text(rule.name)

            if nat_type == "STATIC_1TO1":
                int_ip = _cp_value(rule.internal_ip, "Any")
                ext_ip = _cp_value(rule.external_ip, "Any")
                lines.append(f"# NAT Rule {idx}: 1:1 Static NAT (Bidirectional) for {safe_name}")
                # Outbound: internal -> external
                lines.append(
                    f"mgmt_cli -r true add nat-rule package {_q(safe_pkg)} position {_q('bottom')} "
                    f"name {_q(f'{safe_name}-outbound')} method {_q('static')} "
                    f"original-source {_q(int_ip)} original-destination {_q('Any')} original-service {_q('Any')} "
                    f"translated-source {_q(ext_ip)} translated-destination {_q('Original')} translated-service {_q('Original')} "
                    f"comments {_q(rule.comment)} --format json"
                )
                # Inbound: external -> internal
                lines.append(
                    f"mgmt_cli -r true add nat-rule package {_q(safe_pkg)} position {_q('bottom')} "
                    f"name {_q(f'{safe_name}-inbound')} method {_q('static')} "
                    f"original-source {_q('Any')} original-destination {_q(ext_ip)} original-service {_q('Any')} "
                    f"translated-source {_q('Original')} translated-destination {_q(int_ip)} translated-service {_q('Original')} "
                    f"comments {_q(rule.comment)} --format json"
                )
            elif nat_type == "DNAT":
                orig_src = _cp_value(rule.original_source, "Any")
                orig_dst = _cp_value(rule.original_destination, "Any")
                orig_svc = _cp_value(rule.original_service, "Any")
                trans_src = _cp_value(rule.translated_source, "Original")
                trans_dst = _cp_value(rule.translated_destination, "Original")
                trans_svc = _cp_value(rule.translated_service, "Original")

                lines.append(f"# NAT Rule {idx}: DNAT Inbound Port Translation for {safe_name}")
                lines.append(
                    f"mgmt_cli -r true add nat-rule package {_q(safe_pkg)} position {_q('bottom')} "
                    f"name {_q(safe_name)} method {_q('static')} "
                    f"original-source {_q(orig_src)} original-destination {_q(orig_dst)} original-service {_q(orig_svc)} "
                    f"translated-source {_q(trans_src)} translated-destination {_q(trans_dst)} translated-service {_q(trans_svc)} "
                    f"comments {_q(rule.comment)} --format json"
                )
            elif nat_type == "SNAT":
                orig_src = _cp_value(rule.original_source, "Any")
                orig_dst = _cp_value(rule.original_destination, "Any")
                orig_svc = _cp_value(rule.original_service, "Any")
                trans_src = _cp_value(rule.translated_source, "Original")
                trans_dst = _cp_value(rule.translated_destination, "Original")
                trans_svc = _cp_value(rule.translated_service, "Original")

                lines.append(f"# NAT Rule {idx}: SNAT Egress Masquerade for {safe_name}")
                lines.append(
                    f"mgmt_cli -r true add nat-rule package {_q(safe_pkg)} position {_q('bottom')} "
                    f"name {_q(safe_name)} method {_q('hide')} "
                    f"original-source {_q(orig_src)} original-destination {_q(orig_dst)} original-service {_q(orig_svc)} "
                    f"translated-source {_q(trans_src)} translated-destination {_q(trans_dst)} translated-service {_q(trans_svc)} "
                    f"comments {_q(rule.comment)} --format json"
                )
            else:
                raise ValueError(
                    f"Unsupported NAT type {rule.nat_type!r} in NAT rule '{rule.name}'"
                )

        lines.append("")
        lines.append("echo '>>> [Check Point NAT] Publishing NAT session changes...'")
        lines.append("mgmt_cli -r true publish --format json")
        lines.append("echo '>>> [Check Point NAT] Provisioning Complete!'")

        return "\n".join(lines)

    def generate_nsxt_gateway_nat_json(self, tier0_id: str = "T0-GW-PROD") -> Dict[str, Any]:
        """Generates NSX-T Tier-0 Gateway NAT Policy API JSON payload."""
        nsxt_nat_rules: List[Dict[str, Any]] = []

        for seq_idx, rule in enumerate(self.bundle.nat_rules, 1):
            nat_type = (rule.nat_type or "").upper()
            rule_id = _sanitize_nsxt_id(rule.name)

            if nat_type == "DNAT":
                rule_entry: Dict[str, Any] = {
                    "resource_type": "PolicyNatRule",
                    "id": rule_id,
                    "display_name": rule.name,
                    "sequence_number": seq_idx * 10,
                    "action": "DNAT",
                    "translated_network": _strip_host_mask(rule.translated_destination),
                    "enabled": True,
                    "logging": True,
                    "description": rule.comment,
                }
                if rule.original_source and rule.original_source.upper() != "ANY":
                    rule_entry["source_network"] = _strip_host_mask(rule.original_source)
                if rule.original_destination and rule.original_destination.upper() != "ANY":
                    rule_entry["destination_network"] = _strip_host_mask(rule.original_destination)
                if rule.original_service and rule.original_service.upper() != "ANY":
                    rule_entry["service"] = f"/infra/services/{_sanitize_nsxt_id(rule.original_service)}"
                if rule.translated_service and rule.translated_service.upper() != "ORIGINAL":
                    rule_entry["translated_ports"] = str(rule.translated_service)

                nsxt_nat_rules.append(rule_entry)

            elif nat_type == "SNAT":
                rule_entry = {
                    "resource_type": "PolicyNatRule",
                    "id": rule_id,
                    "display_name": rule.name,
                    "sequence_number": seq_idx * 10,
                    "action": "SNAT",
                    "translated_network": _strip_host_mask(rule.translated_source),
                    "enabled": True,
                    "logging": True,
                    "description": rule.comment,
                }
                if rule.original_source and rule.original_source.upper() != "ANY":
                    rule_entry["source_network"] = _strip_host_mask(rule.original_source)
                if rule.original_destination and rule.original_destination.upper() != "ANY":
                    rule_entry["destination_network"] = _strip_host_mask(rule.original_destination)
                if rule.original_service and rule.original_service.upper() != "ANY":
                    rule_entry["service"] = f"/infra/services/{_sanitize_nsxt_id(rule.original_service)}"

                nsxt_nat_rules.append(rule_entry)

            elif nat_type == "STATIC_1TO1":
                int_ip = _strip_host_mask(rule.internal_ip)
                ext_ip = _strip_host_mask(rule.external_ip)

                rule_entry = {
                    "resource_type": "PolicyNatRule",
                    "id": rule_id,
                    "display_name": rule.name,
                    "sequence_number": seq_idx * 10,
                    "action": "REFLEXIVE",
                    "source_network": int_ip,
                    "translated_network": ext_ip,
                    "enabled": True,
                    "logging": True,
                    "description": rule.comment,
                }
                nsxt_nat_rules.append(rule_entry)

            else:
                raise ValueError(
                    f"Unsupported NAT type {rule.nat_type!r} in NAT rule '{rule.name}'"
                )

        return {
            "resource_type": "NatRulesListResult",
            "tier0_gateway": tier0_id,
            "nat_rules": nsxt_nat_rules,
        }

    def generate_nsxt_json_string(self, tier0_id: str = "T0-GW-PROD", indent: int = 2) -> str:
        """Returns pretty-printed JSON string ready for NSX-T NAT API submission."""
        return json.dumps(self.generate_nsxt_gateway_nat_json(tier0_id), indent=indent)
