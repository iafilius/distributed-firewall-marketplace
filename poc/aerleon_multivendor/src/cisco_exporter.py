"""
Cisco IOS / IOS-XE Extended ACL Exporter
Generates standard Cisco IOS / IOS-XE 'ip access-list extended' configuration files from agnostic policy bundles.
"""
import ipaddress
import re
from typing import List

from models import FirewallPolicyBundle, ServiceObject

MAX_CISCO_REMARK_LEN = 100


class CiscoExporter:
    def __init__(self, bundle: FirewallPolicyBundle):
        self.bundle = bundle

    def _cidr_to_cisco(self, cidr_str: str) -> str:
        """
        Converts IPv4 CIDR (e.g. 10.100.1.0/24 or 10.100.1.10/32) to Cisco host or network + wildcard mask.
        Fails closed on IPv6 addresses or unresolvable non-IP strings.
        """
        if cidr_str.upper() == "ANY" or cidr_str == "0.0.0.0/0":
            return "any"

        try:
            if "/" in cidr_str:
                net = ipaddress.ip_network(cidr_str, strict=False)
            else:
                addr = ipaddress.ip_address(cidr_str)
                net = ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
        except ValueError as exc:
            raise ValueError(
                f"Unresolved or invalid network target '{cidr_str}' in Cisco IPv4 ACL export"
            ) from exc

        if net.version == 6:
            raise ValueError(
                f"IPv6 target '{cidr_str}' is not supported in IPv4 'ip access-list extended'"
            )

        if net.prefixlen == 32:
            return f"host {net.network_address}"
        wildcard = str(ipaddress.IPv4Address(int(net.hostmask)))
        return f"{net.network_address} {wildcard}"

    @staticmethod
    def _sanitize_remark(text: str) -> str:
        cleaned = text.replace("\x00", "").replace("\r", " ").replace("\n", " ").strip()
        return cleaned[:MAX_CISCO_REMARK_LEN]

    @staticmethod
    def _format_port_clause(proto: str, port: str | None) -> str:
        if proto not in ("tcp", "udp") or not port or port.lower() == "any":
            return ""
        if "-" in port:
            start_s, end_s = port.split("-", 1)
            start_p, end_p = int(start_s), int(end_s)
            if not (1 <= start_p <= end_p <= 65535):
                raise ValueError(f"Invalid Cisco ACL port range '{port}'")
            return f" range {start_p} {end_p}"
        port_i = int(port)
        if not (1 <= port_i <= 65535):
            raise ValueError(f"Invalid Cisco ACL port '{port}'")
        return f" eq {port_i}"

    def generate_acl_config(self, acl_name: str = "ENTERPRISE_CORE_INBOUND") -> str:
        """Generates standard Cisco IOS/IOS-XE extended access-list commands."""
        clean_acl_name = acl_name.strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", clean_acl_name):
            raise ValueError(f"Invalid Cisco ACL name: {acl_name!r}")

        action_map = {
            "accept": "permit",
            "drop": "deny",
            "reject": "deny",
        }

        safe_policy_name = self._sanitize_remark(self.bundle.name)
        lines: List[str] = [
            "!",
            "! ===================================================================",
            "! Cisco IOS / IOS-XE Extended Access-List Configuration",
            f"! Generated for Policy: {safe_policy_name}",
            "! ===================================================================",
            f"ip access-list extended {clean_acl_name}",
            "!",
        ]

        for rule in self.bundle.rules:
            action_key = rule.action.lower()
            if action_key not in action_map:
                raise ValueError(
                    f"Unsupported Cisco ACL action {rule.action!r} in rule '{rule.name}'"
                )
            action_kw = action_map[action_key]

            remark_body = self._sanitize_remark(f"[Rule] {rule.name}: {rule.comment}")
            lines.append(f" remark {remark_body}")

            # Resolve Sources (fail closed on unknown names)
            src_targets: List[str] = []
            for s in rule.sources:
                if s.upper() == "ANY":
                    src_targets.append("any")
                elif s in self.bundle.networks:
                    src_targets.extend(
                        self._cidr_to_cisco(c) for c in self.bundle.networks[s].cidrs
                    )
                else:
                    src_targets.append(self._cidr_to_cisco(s))

            # Resolve Destinations (fail closed on unknown names)
            dst_targets: List[str] = []
            for d in rule.destinations:
                if d.upper() == "ANY":
                    dst_targets.append("any")
                elif d in self.bundle.networks:
                    dst_targets.extend(
                        self._cidr_to_cisco(c) for c in self.bundle.networks[d].cidrs
                    )
                else:
                    dst_targets.append(self._cidr_to_cisco(d))

            # Resolve Services (fail closed on unknown names)
            services: List[ServiceObject] = []
            for svc_name in rule.services:
                if svc_name.upper() == "ANY":
                    services.append(ServiceObject(name="ANY", protocol="any", port=None))
                elif svc_name in self.bundle.services:
                    services.append(self.bundle.services[svc_name])
                else:
                    raise ValueError(
                        f"Unresolved service '{svc_name}' in Cisco ACL rule '{rule.name}'"
                    )

            for svc in services:
                proto_raw = svc.protocol.lower()
                if proto_raw == "any":
                    proto = "ip"
                elif proto_raw in ("tcp", "udp", "icmp"):
                    proto = proto_raw
                else:
                    raise ValueError(
                        f"Unsupported Cisco ACL protocol '{svc.protocol}' in rule '{rule.name}'"
                    )

                port_clause = self._format_port_clause(proto, svc.port)

                for src in src_targets:
                    for dst in dst_targets:
                        log_clause = " log" if rule.logging else ""
                        lines.append(
                            f" {action_kw} {proto} {src} {dst}{port_clause}{log_clause}"
                        )

            lines.append("!")

        return "\n".join(lines)
