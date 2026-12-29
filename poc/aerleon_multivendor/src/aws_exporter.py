"""
AWS Security Group & AWS Network Firewall Exporter
Generates AWS EC2 Security Group Ingress/Egress JSON and AWS Network Firewall 5-Tuple Stateful RuleGroup JSON.
"""
import ipaddress
import json
from typing import Any, Dict, List, Optional, Tuple

from models import FirewallPolicyBundle


class AWSExporter:
    def __init__(self, bundle: FirewallPolicyBundle):
        self.bundle = bundle

    def _resolve_cidrs(self, names: List[str]) -> List[str]:
        """Resolves agnostic object names to raw CIDR strings."""
        cidrs: List[str] = []
        for name in names:
            if name.upper() == "ANY":
                cidrs.append("0.0.0.0/0")
            elif name in self.bundle.networks:
                cidrs.extend(self.bundle.networks[name].cidrs)
            else:
                if "/" in name:
                    cidrs.append(name)
                else:
                    addr = ipaddress.ip_address(name)
                    cidrs.append(f"{addr}/{addr.max_prefixlen}")
        return cidrs

    @staticmethod
    def _is_cidr_local(cidr: str, local_nets: List[Any]) -> bool:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return False
        for local_net in local_nets:
            if net.version == local_net.version and net.subnet_of(local_net):
                return True
        return False

    def _parse_sg_service(self, svc_name: str) -> Tuple[str, Optional[int], Optional[int]]:
        """Maps an agnostic service name to AWS Security Group (IpProtocol, FromPort, ToPort)."""
        if svc_name.upper() == "ANY":
            return "-1", None, None

        svc = self.bundle.services.get(svc_name)
        if svc is None:
            raise ValueError(f"Unresolved service '{svc_name}' in AWS Security Group export")

        proto = svc.protocol.lower()
        if proto == "any":
            return "-1", None, None
        if proto == "icmp":
            return "icmp", -1, -1
        if proto in ("tcp", "udp"):
            if not svc.port or svc.port.lower() == "any":
                return proto, 0, 65535
            if "-" in svc.port:
                start_s, end_s = svc.port.split("-", 1)
                start_p, end_p = int(start_s), int(end_s)
                if not (0 <= start_p <= end_p <= 65535):
                    raise ValueError(f"Invalid port range '{svc.port}' for service '{svc_name}'")
                return proto, start_p, end_p
            port = int(svc.port)
            if not (0 <= port <= 65535):
                raise ValueError(f"Invalid port '{svc.port}' for service '{svc_name}'")
            return proto, port, port

        raise ValueError(f"Unsupported protocol '{svc.protocol}' for AWS Security Group")

    @staticmethod
    def _build_sg_permission(
        proto: str,
        from_port: Optional[int],
        to_port: Optional[int],
        cidrs: List[str],
        description: str,
    ) -> Dict[str, Any]:
        clean_desc = description.replace("\r", " ").replace("\n", " ").strip()[:255]
        perm: Dict[str, Any] = {
            "IpProtocol": proto,
            "IpRanges": [{"CidrIp": cidr, "Description": clean_desc} for cidr in cidrs],
        }
        if from_port is not None and to_port is not None:
            perm["FromPort"] = from_port
            perm["ToPort"] = to_port
        return perm

    def generate_security_group_ingress_payload(
        self,
        group_id: str = "sg-0123456789abcdef0",
        local_cidrs: Optional[List[str]] = None,
        strict_allow_only: bool = False,
    ) -> Dict[str, Any]:
        """
        Generates AWS EC2 Security Group IpPermissions (ingress) and IpPermissionsEgress (egress) JSON payload.
        AWS Security Groups are allow-only; drop/reject rules are recorded in SkippedNonAllowRules
        (or raise ValueError when strict_allow_only=True).
        """
        ip_permissions: List[Dict[str, Any]] = []
        ip_permissions_egress: List[Dict[str, Any]] = []
        skipped_non_allow: List[Dict[str, str]] = []

        local_nets = (
            [ipaddress.ip_network(c, strict=False) for c in local_cidrs]
            if local_cidrs
            else []
        )

        for rule in self.bundle.rules:
            action_key = rule.action.lower()
            if action_key in ("drop", "reject"):
                msg = (
                    f"Rule '{rule.name}' has action '{rule.action}', which cannot be enforced by "
                    "allow-only AWS Security Groups; enforce explicit denies at AWS Network Firewall or NACL."
                )
                if strict_allow_only:
                    raise ValueError(msg)
                skipped_non_allow.append(
                    {"rule_name": rule.name, "action": rule.action, "warning": msg}
                )
                continue
            if action_key != "accept":
                raise ValueError(
                    f"Unsupported AWS Security Group action {rule.action!r} in rule '{rule.name}'"
                )

            src_cidrs = self._resolve_cidrs(rule.sources)
            dst_cidrs = self._resolve_cidrs(rule.destinations)
            desc = f"{rule.name}: {rule.comment}"

            if local_nets:
                src_is_local = any(self._is_cidr_local(c, local_nets) for c in src_cidrs)
                dst_is_local = any(self._is_cidr_local(c, local_nets) for c in dst_cidrs)
                emit_ingress = dst_is_local or (not src_is_local and not dst_is_local)
                emit_egress = src_is_local
            else:
                emit_ingress = True
                emit_egress = False

            for svc_name in rule.services:
                proto, from_port, to_port = self._parse_sg_service(svc_name)
                if emit_ingress:
                    ip_permissions.append(
                        self._build_sg_permission(proto, from_port, to_port, src_cidrs, desc)
                    )
                if emit_egress:
                    ip_permissions_egress.append(
                        self._build_sg_permission(proto, from_port, to_port, dst_cidrs, desc)
                    )

        payload: Dict[str, Any] = {
            "GroupId": group_id,
            "Description": f"Automated Ingress/Egress Rules for {self.bundle.name}",
            "IpPermissions": ip_permissions,
            "IpPermissionsEgress": ip_permissions_egress,
        }
        if skipped_non_allow:
            payload["SkippedNonAllowRules"] = skipped_non_allow
        return payload

    def generate_network_firewall_rulegroup(
        self, rule_group_name: str = "AWS-NW-Firewall-Stateful-Rules"
    ) -> Dict[str, Any]:
        """Generates AWS Network Firewall Stateful 5-Tuple RuleGroup JSON payload."""
        stateful_rules: List[Dict[str, Any]] = []
        sid_counter = 100000
        action_map = {"accept": "PASS", "drop": "DROP", "reject": "REJECT"}

        for rule in self.bundle.rules:
            action_key = rule.action.lower()
            if action_key not in action_map:
                raise ValueError(
                    f"Unsupported AWS Network Firewall action {rule.action!r} in rule '{rule.name}'"
                )
            action = action_map[action_key]

            src_cidrs = self._resolve_cidrs(rule.sources)
            dst_cidrs = self._resolve_cidrs(rule.destinations)
            clean_msg = (
                f"{rule.name}: {rule.comment}".replace("\r", " ").replace("\n", " ").strip()
            )

            for svc_name in rule.services:
                if svc_name.upper() == "ANY":
                    proto = "IP"
                    port_str = "ANY"
                else:
                    svc = self.bundle.services.get(svc_name)
                    if svc is None:
                        raise ValueError(
                            f"Unresolved service '{svc_name}' in AWS Network Firewall export"
                        )
                    proto_raw = svc.protocol.lower()
                    if proto_raw == "any":
                        proto = "IP"
                        port_str = "ANY"
                    elif proto_raw == "icmp":
                        proto = "ICMP"
                        port_str = "ANY"
                    elif proto_raw in ("tcp", "udp"):
                        proto = proto_raw.upper()
                        if not svc.port or svc.port.lower() == "any":
                            port_str = "ANY"
                        elif "-" in svc.port:
                            start_s, end_s = svc.port.split("-", 1)
                            port_str = f"{start_s}:{end_s}"
                        else:
                            port_str = str(svc.port)
                    else:
                        raise ValueError(
                            f"Unsupported protocol '{svc.protocol}' in AWS Network Firewall export"
                        )

                for src in src_cidrs:
                    for dst in dst_cidrs:
                        sid_counter += 1
                        stateful_rules.append(
                            {
                                "Action": action,
                                "Header": {
                                    "Protocol": proto,
                                    "Source": src,
                                    "SourcePort": "ANY",
                                    "Direction": "FORWARD",
                                    "Destination": dst,
                                    "DestinationPort": port_str,
                                },
                                "RuleOptions": [
                                    {"Keyword": "sid", "Settings": [str(sid_counter)]},
                                    {"Keyword": "msg", "Settings": [json.dumps(clean_msg)]},
                                ],
                            }
                        )

        return {
            "RuleGroup": {
                "RuleVariables": {},
                "RulesSource": {
                    "StatefulRules": stateful_rules,
                },
            },
            "RuleGroupName": rule_group_name,
            "Type": "STATEFUL",
            "Capacity": max(len(stateful_rules) * 10, 100),
            "Description": f"Automated AWS Network Firewall Stateful Policy for {self.bundle.name}",
        }
