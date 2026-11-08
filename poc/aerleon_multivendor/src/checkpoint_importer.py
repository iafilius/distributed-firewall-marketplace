"""
Check Point Configuration Importer & Converter
Parses Check Point JSON rulebase exports (show-access-rulebase) and converts them into Agnostic Data Models.
"""
import json
import yaml
from typing import Dict, Any
from models import FirewallPolicyBundle, NetworkObject, ServiceObject, PolicyRule

class CheckPointImporter:
    def __init__(self, json_filepath: str):
        self.json_filepath = json_filepath

    def parse(self) -> FirewallPolicyBundle:
        """Parses the Check Point export JSON into a FirewallPolicyBundle."""
        with open(self.json_filepath, 'r') as f:
            data: Dict[str, Any] = json.load(f)

        bundle_name = data.get("name", "Migrated_CheckPoint_Policy").replace(" ", "_")
        bundle = FirewallPolicyBundle(name=bundle_name)

        objects = data.get("objects", {})

        # 1. Parse Hosts
        for host in objects.get("hosts", []):
            name = host["name"]
            ip = host["ipv4-address"]
            bundle.networks[name] = NetworkObject(
                name=name,
                cidrs=[f"{ip}/32"],
                comment=host.get("comments", "Imported from Check Point Host")
            )

        # 2. Parse Networks
        for net in objects.get("networks", []):
            name = net["name"]
            subnet = net["subnet4"]
            mask = net["mask-length4"]
            bundle.networks[name] = NetworkObject(
                name=name,
                cidrs=[f"{subnet}/{mask}"],
                comment=net.get("comments", "Imported from Check Point Network")
            )

        # 3. Parse Groups (flatten or aggregate member IPs)
        for grp in objects.get("groups", []):
            grp_name = grp["name"]
            member_cidrs = []
            for member_name in grp.get("members", []):
                if member_name in bundle.networks:
                    member_cidrs.extend(bundle.networks[member_name].cidrs)
                else:
                    # Lookup direct host/network
                    member_cidrs.append(member_name)
            bundle.networks[grp_name] = NetworkObject(
                name=grp_name,
                cidrs=member_cidrs,
                comment=grp.get("comments", "Imported from Check Point Group")
            )

        # 4. Parse Services
        for svc in objects.get("services-tcp", []):
            name = svc["name"]
            port = str(svc.get("port", "any"))
            bundle.services[name] = ServiceObject(
                name=name,
                protocol="tcp",
                port=port,
                comment=svc.get("comments", "Imported Check Point TCP Service")
            )

        # 5. Parse Rules
        for rule in data.get("rulebase", []):
            if not rule.get("enabled", True):
                continue

            rule_name = rule.get("name", f"Rule_{rule.get('rule-number', 'Unnamed')}")
            sources = rule.get("source", ["Any"])
            destinations = rule.get("destination", ["Any"])
            services = rule.get("service", ["Any"])
            action_raw = rule.get("action", "Drop").lower()
            action = "accept" if action_raw == "accept" else "drop"
            logging = rule.get("track", {}).get("type", "").lower() != "none"
            comment = rule.get("comments", "")

            bundle.rules.append(PolicyRule(
                name=rule_name,
                sources=sources,
                destinations=destinations,
                services=services,
                action=action,
                logging=logging,
                comment=comment
            ))

        return bundle

    def export_to_agnostic_yaml(self, bundle: FirewallPolicyBundle) -> str:
        """Converts the imported bundle into Aerleon-compatible YAML format."""
        yaml_dict = {
            "policy": {
                "header": {
                    "target": "multi_platform",
                    "name": bundle.name,
                    "comment": "Imported and converted from Check Point Management API"
                },
                "terms": []
            }
        }

        for rule in bundle.rules:
            term = {
                "name": rule.name.lower().replace("_", "-"),
                "source": rule.sources,
                "destination": rule.destinations,
                "service": rule.services,
                "action": rule.action,
                "logging": "log" if rule.logging else "syslog",
                "comment": rule.comment
            }
            yaml_dict["policy"]["terms"].append(term)

        return yaml.dump(yaml_dict, sort_keys=False)
