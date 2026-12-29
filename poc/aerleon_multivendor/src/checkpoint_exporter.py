"""
Check Point Configuration Exporter
Generates Check Point mgmt_cli automation scripts and Web API payloads from agnostic policy bundles.
"""
import ipaddress
import shlex
from typing import List

from models import FirewallPolicyBundle


def _clean_text(value: str) -> str:
    """Strips CR/LF/NUL control characters so shell lines and comments cannot be broken."""
    return value.replace("\x00", "").replace("\r", " ").replace("\n", " ").strip()


def _q(value: str) -> str:
    """Shell-quotes a sanitized string for safe Bash mgmt_cli interpolation."""
    return shlex.quote(_clean_text(value))


class CheckPointExporter:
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
            return svc.protocol.lower() == "any" or (
                svc.protocol.lower() in ("tcp", "udp")
                and (not svc.port or svc.port.lower() == "any")
            )
        return False

    def _format_indexed_arg(self, field_name: str, items: List[str], wildcard_fn) -> str:
        resolved: List[str] = []
        for item in items:
            if wildcard_fn(item):
                return f"{field_name} {_q('Any')}"
            if item not in resolved:
                resolved.append(item)

        if not resolved:
            return f"{field_name} {_q('Any')}"
        if len(resolved) == 1:
            return f"{field_name} {_q(resolved[0])}"
        return " ".join(f"{field_name}.{idx} {_q(val)}" for idx, val in enumerate(resolved, 1))

    @staticmethod
    def _emit_cidr_object_cmd(obj_name: str, cidr: str, comment: str) -> str:
        """Emits add host or add network mgmt_cli command for a single CIDR or bare IP."""
        if "/" not in cidr:
            addr = ipaddress.ip_address(cidr)
            return (
                f"mgmt_cli -r true add host name {_q(obj_name)} "
                f"ipv4-address {_q(str(addr))} comments {_q(comment)} --format json"
            )

        net = ipaddress.ip_network(cidr, strict=False)
        if net.prefixlen == net.max_prefixlen:
            return (
                f"mgmt_cli -r true add host name {_q(obj_name)} "
                f"ipv4-address {_q(str(net.network_address))} comments {_q(comment)} --format json"
            )

        return (
            f"mgmt_cli -r true add network name {_q(obj_name)} "
            f"subnet4 {_q(str(net.network_address))} mask-length4 {net.prefixlen} "
            f"comments {_q(comment)} --format json"
        )

    def generate_mgmt_cli_script(self, layer_name: str = "Network") -> str:
        """Generates an executable Bash script with Check Point mgmt_cli commands."""
        safe_bundle_name = _clean_text(self.bundle.name)
        safe_layer = _clean_text(layer_name)

        lines: List[str] = [
            "#!/usr/bin/env bash",
            "# ===================================================================",
            "# Check Point R80/R81 mgmt_cli Automated Policy Provisioning Script",
            f"# Generated for Policy: {safe_bundle_name}",
            "# ===================================================================",
            "set -euo pipefail",
            "",
            "echo '>>> [Check Point] Starting API Object Provisioning...'",
            "",
        ]

        # 1. Provision Network Objects, Hosts & Multi-CIDR Groups
        lines.append("# --- 1. Network Objects & Hosts ---")
        for net_id, net_obj in self.bundle.networks.items():
            concrete_cidrs = [c for c in net_obj.cidrs if c not in ("0.0.0.0/0", "::/0")]
            if not concrete_cidrs:
                lines.append(f"# Network object {_clean_text(net_id)} maps to built-in 'Any'")
                continue

            if len(concrete_cidrs) == 1:
                lines.append(self._emit_cidr_object_cmd(net_id, concrete_cidrs[0], net_obj.comment))
            else:
                member_names: List[str] = []
                for idx, cidr in enumerate(concrete_cidrs, 1):
                    member_name = f"{net_id}_{idx}"
                    member_names.append(member_name)
                    lines.append(self._emit_cidr_object_cmd(member_name, cidr, net_obj.comment))
                members_args = " ".join(
                    f"members.{idx} {_q(m)}" for idx, m in enumerate(member_names, 1)
                )
                lines.append(
                    f"mgmt_cli -r true add group name {_q(net_id)} {members_args} "
                    f"comments {_q(net_obj.comment)} --format json"
                )

        lines.append("")

        # 2. Provision Service Objects
        lines.append("# --- 2. Service Objects ---")
        for svc_id, svc_obj in self.bundle.services.items():
            proto = svc_obj.protocol.lower()
            if proto == "tcp" and svc_obj.port and svc_obj.port.lower() != "any":
                lines.append(
                    f"mgmt_cli -r true add service-tcp name {_q(svc_id)} "
                    f"port {_q(svc_obj.port)} comments {_q(svc_obj.comment)} --format json"
                )
            elif proto == "udp" and svc_obj.port and svc_obj.port.lower() != "any":
                lines.append(
                    f"mgmt_cli -r true add service-udp name {_q(svc_id)} "
                    f"port {_q(svc_obj.port)} comments {_q(svc_obj.comment)} --format json"
                )
            elif proto == "icmp":
                lines.append(
                    f"mgmt_cli -r true add service-icmp name {_q(svc_id)} "
                    f"icmp-type 8 comments {_q(svc_obj.comment)} --format json"
                )

        lines.append("")

        # 3. Provision Access Rules
        action_map = {
            "accept": "Accept",
            "drop": "Drop",
            "reject": "Reject",
        }
        lines.append(f"# --- 3. Access Rules for Layer: {safe_layer} ---")
        for rule in self.bundle.rules:
            action_key = rule.action.lower()
            if action_key not in action_map:
                raise ValueError(
                    f"Unsupported Check Point action {rule.action!r} in rule '{rule.name}'"
                )

            src_arg = self._format_indexed_arg("source", rule.sources, self._is_wildcard_network)
            dst_arg = self._format_indexed_arg(
                "destination", rule.destinations, self._is_wildcard_network
            )
            svc_arg = self._format_indexed_arg("service", rule.services, self._is_wildcard_service)
            action_str = action_map[action_key]
            track_str = "Log" if rule.logging else "None"

            lines.append(
                f"mgmt_cli -r true add access-rule layer {_q(safe_layer)} position {_q('bottom')} "
                f"name {_q(rule.name)} {src_arg} {dst_arg} {svc_arg} "
                f"action {_q(action_str)} track.type {_q(track_str)} "
                f"comments {_q(rule.comment)} --format json"
            )

        lines.append("")
        lines.append("# --- 4. Publish Changes ---")
        lines.append("echo '>>> [Check Point] Publishing session changes...'")
        lines.append("mgmt_cli -r true publish --format json")
        lines.append("echo '>>> [Check Point] Deployment Complete!'")

        return "\n".join(lines)
