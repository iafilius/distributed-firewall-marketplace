"""
Palo Alto Networks (PAN-OS) Security Policy Exporter
Generates PAN-OS CLI 'set rulebase security rules' commands from agnostic policy bundles.
"""
from typing import List
from models import FirewallPolicyBundle

class PaloAltoExporter:
    def __init__(self, bundle: FirewallPolicyBundle):
        self.bundle = bundle

    def generate_panos_set_commands(self, vsys: str = "vsys1") -> str:
        """Generates executable PAN-OS CLI set configuration commands."""
        lines: List[str] = [
            "# ===================================================================",
            "# Palo Alto Networks PAN-OS Automated Security Rulebase Configuration",
            f"# Generated for Policy: {self.bundle.name}",
            "# ===================================================================",
            "set cli config-output-format set",
            "configure",
            ""
        ]

        # 1. Address Objects
        lines.append("# --- 1. Address Objects ---")
        for net_id, net_obj in self.bundle.networks.items():
            for idx, cidr in enumerate(net_obj.cidrs):
                obj_name = net_id if len(net_obj.cidrs) == 1 else f"{net_id}_{idx+1}"
                lines.append(f"set address {obj_name} ip-netmask {cidr} description \"{net_obj.comment}\"")

        lines.append("")

        # 2. Custom Services
        lines.append("# --- 2. Custom Services ---")
        for svc_id, svc_obj in self.bundle.services.items():
            if svc_obj.protocol.lower() in ("tcp", "udp") and svc_obj.port:
                lines.append(f"set service {svc_id} protocol {svc_obj.protocol.lower()} port {svc_obj.port} description \"{svc_obj.comment}\"")

        lines.append("")

        # 3. Security Rules
        lines.append("# --- 3. Security Rules ---")
        for rule in self.bundle.rules:
            rule_id = rule.name
            action_kw = "allow" if rule.action.lower() == "accept" else "deny"

            src_str = " ".join(rule.sources) if rule.sources and rule.sources != ["ANY"] else "any"
            dst_str = " ".join(rule.destinations) if rule.destinations and rule.destinations != ["ANY"] else "any"
            svc_str = " ".join(rule.services) if rule.services and rule.services != ["ANY"] else "any"

            lines.append(f"set rulebase security rules \"{rule_id}\" to any")
            lines.append(f"set rulebase security rules \"{rule_id}\" from any")
            lines.append(f"set rulebase security rules \"{rule_id}\" source [ {src_str} ]")
            lines.append(f"set rulebase security rules \"{rule_id}\" destination [ {dst_str} ]")
            lines.append(f"set rulebase security rules \"{rule_id}\" service [ {svc_str} ]")
            lines.append(f"set rulebase security rules \"{rule_id}\" application any")
            lines.append(f"set rulebase security rules \"{rule_id}\" action {action_kw}")
            if rule.logging:
                lines.append(f"set rulebase security rules \"{rule_id}\" log-end yes")
            lines.append(f"set rulebase security rules \"{rule_id}\" description \"{rule.comment}\"")
            lines.append("")

        lines.append("commit")
        return "\n".join(lines)
