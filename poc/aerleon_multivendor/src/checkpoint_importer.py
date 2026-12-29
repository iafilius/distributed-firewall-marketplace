"""
Check Point Configuration Importer & Converter
Parses Check Point JSON rulebase exports (show-access-rulebase) and converts them into Agnostic Data Models.
"""
import ipaddress
import json
import re
from typing import Any, Dict, List, Set

import yaml
from models import FirewallPolicyBundle, NetworkObject, PolicyRule, ServiceObject


def _sanitize_rule_name(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", raw.lower()).strip("-")
    if not cleaned:
        return "unnamed-rule"
    if not cleaned[0].isalnum():
        cleaned = f"r-{cleaned}"
    return cleaned


class CheckPointImporter:
    def __init__(self, json_filepath: str):
        self.json_filepath = json_filepath

    @staticmethod
    def _resolve_group_cidrs(
        group_name: str,
        groups_by_name: Dict[str, Dict[str, Any]],
        resolved_networks: Dict[str, NetworkObject],
        visiting: Set[str],
    ) -> List[str]:
        """Recursively resolves nested Check Point groups with cycle detection."""
        if group_name in visiting:
            raise ValueError(
                f"Circular Check Point group reference detected involving '{group_name}'"
            )

        visiting.add(group_name)
        member_cidrs: List[str] = []

        grp = groups_by_name[group_name]
        for member_name in grp.get("members", []):
            if member_name in resolved_networks:
                for cidr in resolved_networks[member_name].cidrs:
                    if cidr not in member_cidrs:
                        member_cidrs.append(cidr)
            elif member_name in groups_by_name:
                nested = CheckPointImporter._resolve_group_cidrs(
                    member_name, groups_by_name, resolved_networks, visiting
                )
                for cidr in nested:
                    if cidr not in member_cidrs:
                        member_cidrs.append(cidr)
            else:
                # Allow valid inline IP/CIDR literals; fail closed on dangling names
                try:
                    if "/" in member_name:
                        net = ipaddress.ip_network(member_name, strict=False)
                        cidr = str(net)
                    else:
                        addr = ipaddress.ip_address(member_name)
                        cidr = f"{addr}/{addr.max_prefixlen}"
                except ValueError as exc:
                    raise ValueError(
                        f"Unresolved member '{member_name}' in Check Point group '{group_name}'"
                    ) from exc
                if cidr not in member_cidrs:
                    member_cidrs.append(cidr)

        visiting.remove(group_name)
        return member_cidrs

    def parse(self) -> FirewallPolicyBundle:
        """Parses the Check Point export JSON into a FirewallPolicyBundle."""
        with open(self.json_filepath, "r", encoding="utf-8") as f:
            data: Dict[str, Any] = json.load(f)

        bundle_name = data.get("name", "Migrated_CheckPoint_Policy").replace(" ", "_")
        bundle = FirewallPolicyBundle(name=bundle_name)

        objects = data.get("objects") or {}

        # 1. Parse Hosts
        for host in objects.get("hosts", []):
            name = host["name"]
            ip = host["ipv4-address"]
            bundle.networks[name] = NetworkObject(
                name=name,
                cidrs=[f"{ip}/32"],
                comment=host.get("comments", "Imported from Check Point Host"),
            )

        # 2. Parse Networks
        for net in objects.get("networks", []):
            name = net["name"]
            subnet = net["subnet4"]
            mask = net["mask-length4"]
            bundle.networks[name] = NetworkObject(
                name=name,
                cidrs=[f"{subnet}/{mask}"],
                comment=net.get("comments", "Imported from Check Point Network"),
            )

        # 3. Parse Groups (recursively flatten nested groups with cycle detection)
        raw_groups = objects.get("groups", [])
        groups_by_name: Dict[str, Dict[str, Any]] = {g["name"]: g for g in raw_groups}
        for grp in raw_groups:
            grp_name = grp["name"]
            if grp_name in bundle.networks:
                continue
            member_cidrs = self._resolve_group_cidrs(
                grp_name, groups_by_name, bundle.networks, visiting=set()
            )
            bundle.networks[grp_name] = NetworkObject(
                name=grp_name,
                cidrs=member_cidrs,
                comment=grp.get("comments", "Imported from Check Point Group"),
            )

        # 4. Parse Services (TCP, UDP, ICMP)
        for svc in objects.get("services-tcp", []):
            name = svc["name"]
            raw_port = svc.get("port")
            port = "any" if raw_port is None else str(raw_port)
            bundle.services[name] = ServiceObject(
                name=name,
                protocol="tcp",
                port=port,
                comment=svc.get("comments", "Imported Check Point TCP Service"),
            )

        for svc in objects.get("services-udp", []):
            name = svc["name"]
            raw_port = svc.get("port")
            port = "any" if raw_port is None else str(raw_port)
            bundle.services[name] = ServiceObject(
                name=name,
                protocol="udp",
                port=port,
                comment=svc.get("comments", "Imported Check Point UDP Service"),
            )

        for svc in objects.get("services-icmp", []):
            name = svc["name"]
            bundle.services[name] = ServiceObject(
                name=name,
                protocol="icmp",
                port="any",
                comment=svc.get("comments", "Imported Check Point ICMP Service"),
            )

        # 5. Parse Rules
        action_map = {
            "accept": "accept",
            "drop": "drop",
            "reject": "reject",
        }

        for rule in data.get("rulebase", []):
            if not rule.get("enabled", True):
                continue

            rule_name = rule.get("name", f"Rule_{rule.get('rule-number', 'Unnamed')}")

            # Fail closed on negated criteria — ignoring negate inverts security policy!
            if (
                rule.get("source-negate")
                or rule.get("destination-negate")
                or rule.get("service-negate")
            ):
                raise NotImplementedError(
                    f"Negated rule criteria (source-negate/destination-negate/service-negate) "
                    f"are not supported for Check Point rule '{rule_name}'; failing closed."
                )

            sources = rule.get("source", ["Any"])
            destinations = rule.get("destination", ["Any"])
            services = rule.get("service", ["Any"])

            action_raw = str(rule.get("action", "Drop")).lower()
            if action_raw not in action_map:
                raise ValueError(
                    f"Unsupported Check Point action {rule.get('action')!r} in rule '{rule_name}'"
                )
            action = action_map[action_raw]

            track_obj = rule.get("track")
            if isinstance(track_obj, dict):
                track_type = str(track_obj.get("type") or "none").lower()
            else:
                track_type = "none"
            logging = track_type != "none"

            comment = rule.get("comments") or ""

            bundle.rules.append(
                PolicyRule(
                    name=rule_name,
                    sources=sources,
                    destinations=destinations,
                    services=services,
                    action=action,
                    logging=logging,
                    comment=comment,
                )
            )

        return bundle

    def export_to_agnostic_yaml(self, bundle: FirewallPolicyBundle) -> str:
        """Converts the imported bundle into Aerleon-compatible YAML format."""
        yaml_dict = {
            "policy": {
                "header": {
                    "target": "multi_platform",
                    "name": bundle.name,
                    "comment": "Imported and converted from Check Point Management API",
                },
                "terms": [],
            }
        }

        for rule in bundle.rules:
            term = {
                "name": _sanitize_rule_name(rule.name),
                "source": rule.sources,
                "destination": rule.destinations,
                "service": rule.services,
                "action": rule.action,
                "logging": "log" if rule.logging else "none",
                "comment": rule.comment,
            }
            yaml_dict["policy"]["terms"].append(term)

        return yaml.dump(yaml_dict, sort_keys=False)
