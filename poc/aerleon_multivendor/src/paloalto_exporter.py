"""
Palo Alto Networks (PAN-OS) Security Policy Exporter
Generates PAN-OS CLI 'set rulebase security rules' commands from agnostic policy bundles.
"""
from typing import List

from models import FirewallPolicyBundle


def _escape_panos_str(value: str) -> str:
    """Strips control newlines and escapes embedded quotes for PAN-OS double-quoted CLI strings."""
    cleaned = value.replace("\x00", "").replace("\r", " ").replace("\n", " ").strip()
    return cleaned.replace("\\", "\\\\").replace('"', '\\"')


class PaloAltoExporter:
    def __init__(self, bundle: FirewallPolicyBundle):
        self.bundle = bundle

    def _is_wildcard_network(self, name: str) -> bool:
        if name.upper() == "ANY" or name in ("0.0.0.0/0", "::/0"):
            return True
        if name in self.bundle.networks:
            cidrs = self.bundle.networks[name].cidrs
            return bool(cidrs) and all(c in ("0.0.0.0/0", "::/0") for c in cidrs)
        return False

    def _is_wildcard_service(self, name: str) -> bool:
        if name.upper() == "ANY":
            return True
        if name in self.bundle.services:
            svc = self.bundle.services[name]
            proto = svc.protocol.lower()
            return proto in ("any", "icmp") or (not svc.port or svc.port.lower() == "any")
        return False

    @staticmethod
    def _format_list(items: List[str], wildcard_fn) -> str:
        """Formats PAN-OS object list; emits unbracketed 'any' for wildcards (never '[ any ]')."""
        resolved: List[str] = []
        for item in items:
            if wildcard_fn(item):
                return "any"
            if item not in resolved:
                resolved.append(item)

        if not resolved:
            return "any"
        return f"[ {' '.join(resolved)} ]"

    def generate_panos_set_commands(self, vsys: str = "vsys1") -> str:
        """Generates executable PAN-OS CLI set configuration commands."""
        safe_bundle_name = _escape_panos_str(self.bundle.name)
        lines: List[str] = [
            "# ===================================================================",
            "# Palo Alto Networks PAN-OS Automated Security Rulebase Configuration",
            f"# Generated for Policy: {safe_bundle_name}",
            "# ===================================================================",
            "set cli config-output-format set",
            "configure",
            "",
        ]

        # 1. Address Objects & Multi-CIDR Address Groups
        lines.append("# --- 1. Address Objects ---")
        for net_id, net_obj in self.bundle.networks.items():
            concrete_cidrs = [c for c in net_obj.cidrs if c not in ("0.0.0.0/0", "::/0")]
            if not concrete_cidrs:
                continue

            desc = _escape_panos_str(net_obj.comment)
            if len(concrete_cidrs) == 1:
                lines.append(
                    f"set address {net_id} ip-netmask {concrete_cidrs[0]} description \"{desc}\""
                )
            else:
                member_names: List[str] = []
                for idx, cidr in enumerate(concrete_cidrs, 1):
                    member_name = f"{net_id}_{idx}"
                    member_names.append(member_name)
                    lines.append(
                        f"set address {member_name} ip-netmask {cidr} description \"{desc}\""
                    )
                lines.append(
                    f"set address-group {net_id} static [ {' '.join(member_names)} ]"
                )

        lines.append("")

        # 2. Custom Services (TCP/UDP single port or port range)
        lines.append("# --- 2. Custom Services ---")
        for svc_id, svc_obj in self.bundle.services.items():
            proto = svc_obj.protocol.lower()
            if proto in ("tcp", "udp") and svc_obj.port and svc_obj.port.lower() != "any":
                desc = _escape_panos_str(svc_obj.comment)
                lines.append(
                    f"set service {svc_id} protocol {proto} port {svc_obj.port} description \"{desc}\""
                )

        lines.append("")

        # 3. Security Rules
        action_map = {
            "accept": "allow",
            "drop": "deny",
            "reject": "reset-both",
        }
        lines.append("# --- 3. Security Rules ---")
        for rule in self.bundle.rules:
            action_key = rule.action.lower()
            if action_key not in action_map:
                raise ValueError(
                    f"Unsupported PAN-OS action {rule.action!r} in rule '{rule.name}'"
                )

            rule_id = _escape_panos_str(rule.name)
            action_kw = action_map[action_key]

            src_expr = self._format_list(rule.sources, self._is_wildcard_network)
            dst_expr = self._format_list(rule.destinations, self._is_wildcard_network)
            svc_expr = self._format_list(rule.services, self._is_wildcard_service)

            # Determine application clause (ICMP services use PAN-OS application 'icmp')
            has_icmp = any(
                s in self.bundle.services and self.bundle.services[s].protocol.lower() == "icmp"
                for s in rule.services
            )
            only_icmp = bool(rule.services) and all(
                s in self.bundle.services and self.bundle.services[s].protocol.lower() == "icmp"
                for s in rule.services
            )
            app_expr = "[ icmp ]" if (has_icmp and only_icmp) else "any"

            lines.append(f"set rulebase security rules \"{rule_id}\" to any")
            lines.append(f"set rulebase security rules \"{rule_id}\" from any")
            lines.append(f"set rulebase security rules \"{rule_id}\" source {src_expr}")
            lines.append(f"set rulebase security rules \"{rule_id}\" destination {dst_expr}")
            lines.append(f"set rulebase security rules \"{rule_id}\" service {svc_expr}")
            lines.append(f"set rulebase security rules \"{rule_id}\" application {app_expr}")
            lines.append(f"set rulebase security rules \"{rule_id}\" action {action_kw}")
            if rule.logging:
                lines.append(f"set rulebase security rules \"{rule_id}\" log-end yes")
            lines.append(
                f"set rulebase security rules \"{rule_id}\" description \"{_escape_panos_str(rule.comment)}\""
            )
            lines.append("")

        lines.append("commit")
        return "\n".join(lines)
