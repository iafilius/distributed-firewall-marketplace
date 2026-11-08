"""
Cisco IOS / IOS-XE Extended ACL Exporter
Generates standard Cisco IOS / IOS-XE 'ip access-list extended' configuration files from agnostic policy bundles.
"""
import ipaddress
from typing import List
from models import FirewallPolicyBundle, PolicyRule, NetworkObject, ServiceObject

class CiscoExporter:
    def __init__(self, bundle: FirewallPolicyBundle):
        self.bundle = bundle

    def _cidr_to_cisco(self, cidr_str: str) -> str:
        """Converts CIDR (e.g. 203.0.113.0/24 or 203.0.113.10/32) to Cisco host or network + wildcard mask."""
        if cidr_str.upper() == "ANY" or cidr_str == "0.0.0.0/0":
            return "any"

        try:
            net = ipaddress.ip_network(cidr_str if "/" in cidr_str else f"{cidr_str}/32", strict=False)
            if net.prefixlen == 32:
                return f"host {net.network_address}"
            else:
                wildcard = str(ipaddress.IPv4Address(int(net.hostmask)))
                return f"{net.network_address} {wildcard}"
        except ValueError:
            return cidr_str

    def generate_acl_config(self, acl_name: str = "ENTERPRISE_CORE_INBOUND") -> str:
        """Generates standard Cisco IOS/IOS-XE extended access-list commands."""
        lines: List[str] = [
            "!",
            "! ===================================================================",
            f"! Cisco IOS / IOS-XE Extended Access-List Configuration",
            f"! Generated for Policy: {self.bundle.name}",
            "! ===================================================================",
            "ip access-list extended " + acl_name,
            "!"
        ]

        for rule in self.bundle.rules:
            lines.append(f" remark [Rule] {rule.name}: {rule.comment}")

            action_kw = "permit" if rule.action.lower() == "accept" else "deny"

            # Resolve Sources
            src_targets = []
            for s in rule.sources:
                if s in self.bundle.networks:
                    src_targets.extend([self._cidr_to_cisco(c) for c in self.bundle.networks[s].cidrs])
                else:
                    src_targets.append(self._cidr_to_cisco(s))

            # Resolve Destinations
            dst_targets = []
            for d in rule.destinations:
                if d in self.bundle.networks:
                    dst_targets.extend([self._cidr_to_cisco(c) for c in self.bundle.networks[d].cidrs])
                else:
                    dst_targets.append(self._cidr_to_cisco(d))

            # Resolve Services
            services = []
            for svc_name in rule.services:
                if svc_name in self.bundle.services:
                    services.append(self.bundle.services[svc_name])
                else:
                    services.append(ServiceObject(name=svc_name, protocol="ip", port=None))

            for svc in services:
                proto = svc.protocol.lower() if svc.protocol != "any" else "ip"
                port_clause = f" eq {svc.port}" if svc.port and svc.port.lower() != "any" and proto in ("tcp", "udp") else ""

                for src in src_targets:
                    for dst in dst_targets:
                        log_clause = " log" if rule.logging else ""
                        lines.append(f" {action_kw} {proto} {src} {dst}{port_clause}{log_clause}")

            lines.append("!")

        return "\n".join(lines)
