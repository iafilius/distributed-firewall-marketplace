"""
Check Point Configuration Exporter
Generates Check Point mgmt_cli automation scripts and Web API payloads from agnostic policy bundles.
"""
from typing import List
from models import FirewallPolicyBundle

class CheckPointExporter:
    def __init__(self, bundle: FirewallPolicyBundle):
        self.bundle = bundle

    def generate_mgmt_cli_script(self, layer_name: str = "Network") -> str:
        """Generates an executable Bash script with Check Point mgmt_cli commands."""
        lines: List[str] = [
            "#!/usr/bin/env bash",
            "# ===================================================================",
            "# Check Point R80/R81 mgmt_cli Automated Policy Provisioning Script",
            f"# Generated for Policy: {self.bundle.name}",
            "# ===================================================================",
            "set -euo pipefail",
            "",
            "echo '>>> [Check Point] Starting API Object Provisioning...'",
            ""
        ]

        # 1. Provision Network Objects & Hosts
        lines.append("# --- 1. Network Objects & Hosts ---")
        for net_id, net_obj in self.bundle.networks.items():
            for idx, cidr in enumerate(net_obj.cidrs):
                obj_name = net_id if len(net_obj.cidrs) == 1 else f"{net_id}_{idx+1}"
                if "/32" in cidr:
                    ip = cidr.replace("/32", "")
                    lines.append(f"mgmt_cli -r true add host name \"{obj_name}\" ipv4-address \"{ip}\" comments \"{net_obj.comment}\" --format json")
                else:
                    ip, mask = cidr.split("/")
                    lines.append(f"mgmt_cli -r true add network name \"{obj_name}\" subnet4 \"{ip}\" mask-length4 {mask} comments \"{net_obj.comment}\" --format json")

        lines.append("")

        # 2. Provision Service Objects
        lines.append("# --- 2. Service Objects ---")
        for svc_id, svc_obj in self.bundle.services.items():
            if svc_obj.protocol.lower() == "tcp" and svc_obj.port:
                lines.append(f"mgmt_cli -r true add service-tcp name \"{svc_id}\" port \"{svc_obj.port}\" comments \"{svc_obj.comment}\" --format json")
            elif svc_obj.protocol.lower() == "udp" and svc_obj.port:
                lines.append(f"mgmt_cli -r true add service-udp name \"{svc_id}\" port \"{svc_obj.port}\" comments \"{svc_obj.comment}\" --format json")

        lines.append("")

        # 3. Provision Access Rules
        lines.append(f"# --- 3. Access Rules for Layer: {layer_name} ---")
        for idx, rule in enumerate(self.bundle.rules, 1):
            src_str = " ".join([f'"{s}"' for s in rule.sources]) if rule.sources and rule.sources != ["ANY"] else '"Any"'
            dst_str = " ".join([f'"{d}"' for d in rule.destinations]) if rule.destinations and rule.destinations != ["ANY"] else '"Any"'
            svc_str = " ".join([f'"{s}"' for s in rule.services]) if rule.services and rule.services != ["ANY"] else '"Any"'
            action_str = "Accept" if rule.action.lower() == "accept" else "Drop"
            track_str = "Log" if rule.logging else "None"

            lines.append(
                f"mgmt_cli -r true add access-rule layer \"{layer_name}\" position \"bottom\" "
                f"name \"{rule.name}\" source {src_str} destination {dst_str} service {svc_str} "
                f"action \"{action_str}\" track.type \"{track_str}\" comments \"{rule.comment}\" --format json"
            )

        lines.append("")
        lines.append("# --- 4. Publish Changes ---")
        lines.append("echo '>>> [Check Point] Publishing session changes...'")
        lines.append("mgmt_cli -r true publish --format json")
        lines.append("echo '>>> [Check Point] Deployment Complete!'")

        return "\n".join(lines)
