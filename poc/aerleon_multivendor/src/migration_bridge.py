"""
Migration Bridge & Multi-Vendor Firewall + Routing Orchestrator (East-West & North-South)
Executes:
1. Agnostic YAML Policy Ingestion (Networks, Services, Security Policies, NAT)
2. Two-Tier Routing Topology Path Solver (Intra-Zone East-West & Inter-Zone North-South)
3. Targeted Per-Device Generation across 8 Enforcement Platforms:
   - VMware NSX-T DFW (Policy API JSON)
   - AWS Security Groups (EC2 Ingress/Egress JSON)
   - Azure NSG (ARM SecurityRules JSON)
   - Check Point R80/R81 (mgmt_cli Bash Script)
   - Cisco IOS / IOS-XE (Extended ACL CLI)
   - AWS Network Firewall (Stateful RuleGroup JSON)
   - Azure Firewall (RuleCollectionGroup JSON)
   - Palo Alto Networks (PAN-OS 'set' CLI)
4. Multi-Vendor Perimeter NAT Generation (Check Point & NSX-T Tier-0 Gateway)
5. Reverse Vendor Migration (Check Point Export JSON -> Agnostic Model -> Migrated NSX-T Policy)
"""
import json
import os
from typing import List

import yaml
from aws_exporter import AWSExporter
from azure_exporter import AzureExporter
from checkpoint_exporter import CheckPointExporter
from checkpoint_importer import CheckPointImporter
from cisco_exporter import CiscoExporter
from models import FirewallPolicyBundle, NatRule, NetworkObject, PolicyRule, ServiceObject
from nat_exporter import NatExporter
from nsxt_exporter import NSXTExporter
from paloalto_exporter import PaloAltoExporter
from topology_router import TopologyRouter


def load_agnostic_yaml_bundle(policies_dir: str) -> FirewallPolicyBundle:
    """Loads networks.yaml, services.yaml, policies.yaml, and nat_policies.yaml into a FirewallPolicyBundle."""
    bundle = FirewallPolicyBundle(name="Enterprise_Mesh_Security_Policy")

    # 1. Load Networks
    net_path = os.path.join(policies_dir, "networks.yaml")
    if os.path.exists(net_path):
        with open(net_path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
            net_data = raw.get("networks") or {}
            for name, details in net_data.items():
                details = details or {}
                bundle.networks[name] = NetworkObject(
                    name=name,
                    cidrs=details.get("values") or [],
                    comment=details.get("comment") or "",
                )

    # 2. Load Services
    svc_path = os.path.join(policies_dir, "services.yaml")
    if os.path.exists(svc_path):
        with open(svc_path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
            svc_data = raw.get("services") or {}
            for name, details in svc_data.items():
                details = details or {}
                raw_port = details.get("port", "any")
                port_val = "any" if raw_port is None else str(raw_port)
                bundle.services[name] = ServiceObject(
                    name=name,
                    protocol=details.get("protocol") or "tcp",
                    port=port_val,
                    comment=details.get("comment") or "",
                )

    # 3. Load Policies
    pol_path = os.path.join(policies_dir, "policies.yaml")
    if os.path.exists(pol_path):
        with open(pol_path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
            pol_data = raw.get("policy") or {}
            header = pol_data.get("header") or {}
            bundle.name = header.get("name") or bundle.name
            for term in pol_data.get("terms") or []:
                logging_mode = term.get("logging", "log")
                bundle.rules.append(
                    PolicyRule(
                        name=term.get("name"),
                        sources=term.get("source") or [],
                        destinations=term.get("destination") or [],
                        services=term.get("service") or [],
                        action=term.get("action") or "accept",
                        logging=logging_mode in ("log", "syslog"),
                        comment=term.get("comment") or "",
                    )
                )

    # 4. Load NAT Policies
    nat_path = os.path.join(policies_dir, "nat_policies.yaml")
    if os.path.exists(nat_path):
        with open(nat_path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
            nat_data = raw.get("nat_rules") or []
            for nat_entry in nat_data:
                raw_trans_svc = nat_entry.get("translated_service", "ORIGINAL")
                trans_svc = "ORIGINAL" if raw_trans_svc is None else str(raw_trans_svc)
                bundle.nat_rules.append(
                    NatRule(
                        name=nat_entry.get("name"),
                        nat_type=nat_entry.get("type") or "DNAT",
                        original_source=nat_entry.get("original_source") or "ANY",
                        original_destination=nat_entry.get("original_destination") or "ANY",
                        original_service=nat_entry.get("original_service") or "ANY",
                        translated_source=nat_entry.get("translated_source") or "ORIGINAL",
                        translated_destination=nat_entry.get("translated_destination") or "ORIGINAL",
                        translated_service=trans_svc,
                        internal_ip=nat_entry.get("internal_ip"),
                        external_ip=nat_entry.get("external_ip"),
                        comment=nat_entry.get("comment") or "",
                    )
                )

    return bundle


def _local_cidrs_for_ep(router: TopologyRouter, ep_id: str) -> List[str]:
    cidrs: List[str] = []
    for zone_info in router.zones.values():
        if zone_info.get("east_west_enforcement") == ep_id:
            cidrs.extend(zone_info.get("subnets", []))
    return cidrs


def run_orchestration(base_dir: str) -> None:
    """Executes the full multi-vendor compilation, two-tier routing path solver, and migration workflow."""
    policies_dir = os.path.join(base_dir, "policies")
    data_dir = os.path.join(base_dir, "data")
    output_dir = os.path.join(base_dir, "output")
    os.makedirs(output_dir, exist_ok=True)

    print("==================================================================")
    print("🔥 Aerleon Multi-Vendor Orchestrator (East-West & North-South)")
    print("==================================================================")

    # Step 1: Load Agnostic Bundle
    print("\n[Step 1] Loading Platform-Agnostic Policy Definitions (YAML)...")
    bundle = load_agnostic_yaml_bundle(policies_dir)
    print(
        f"  -> Loaded {len(bundle.networks)} Networks, {len(bundle.services)} Services, "
        f"{len(bundle.rules)} Security Rules, {len(bundle.nat_rules)} NAT Rules."
    )

    # Step 2: Routing Topology Path Finding
    print("\n------------------------------------------------------------------")
    print("🌐 Two-Tier Routing Topology & Path Finding Engine (routing_topology.json)")
    print("------------------------------------------------------------------")
    topology_path = os.path.join(data_dir, "routing_topology.json")
    router = TopologyRouter(topology_path)
    print(
        f"  -> Loaded Topology: {len(router.zones)} Zones & "
        f"{len(router.enforcement_points)} Enforcement Points."
    )

    enforcement_plan = []
    print("\n[Step 2] Calculating Traversed Firewalls per Rule (East-West & North-South):")
    for rule in bundle.rules:
        traversed_eps = router.get_enforcement_points_for_rule(rule, bundle.networks)
        print(f"  • Rule '{rule.name}':")
        print(
            f"      Traversed Firewalls: "
            f"{traversed_eps if traversed_eps else 'Perimeter / Direct Drop'}"
        )
        enforcement_plan.append(
            {
                "rule_name": rule.name,
                "sources": rule.sources,
                "destinations": rule.destinations,
                "traversed_enforcement_points": traversed_eps,
            }
        )

    plan_out_path = os.path.join(output_dir, "enforcement_routing_plan.json")
    with open(plan_out_path, "w", encoding="utf-8") as f:
        json.dump(enforcement_plan, f, indent=2)
    print(f"  -> Saved Full Routing Plan: {plan_out_path}")

    # Step 3: Targeted Per-Device Firewall Rule Generation (8 Platforms)
    print("\n[Step 3] Generating Targeted Multi-Vendor Configurations:")
    for ep_id, ep_info in router.enforcement_points.items():
        filtered_bundle = router.filter_bundle_for_enforcement_point(bundle, ep_id)
        vendor = ep_info["vendor"]
        tier = ep_info.get("tier", "NORTH_SOUTH")
        location = ep_info["location"]
        num_rules = len(filtered_bundle.rules)
        local_cidrs = _local_cidrs_for_ep(router, ep_id) or None

        if vendor == "CHECKPOINT":
            cp_exporter = CheckPointExporter(filtered_bundle)
            script = cp_exporter.generate_mgmt_cli_script(layer_name="Network")
            out_file = os.path.join(output_dir, f"targeted_{ep_id}.sh")
            with open(out_file, "w", encoding="utf-8") as f:
                f.write(script)
            print(
                f"  • [{ep_id}] Check Point R80/R81 [{tier}] ({location}): "
                f"{num_rules} Rules Installed -> {out_file}"
            )

        elif vendor == "VMWARE_NSXT":
            nsxt_exporter = NSXTExporter(filtered_bundle)
            payload = nsxt_exporter.generate_json_string()
            out_file = os.path.join(output_dir, f"targeted_{ep_id}.json")
            with open(out_file, "w", encoding="utf-8") as f:
                f.write(payload)
            print(
                f"  • [{ep_id}] VMware NSX-T DFW [{tier}] ({location}): "
                f"{num_rules} Rules Installed -> {out_file}"
            )

        elif vendor == "CISCO_IOS":
            cisco_exporter = CiscoExporter(filtered_bundle)
            config = cisco_exporter.generate_acl_config(
                acl_name=f"ACL_{ep_id.upper().replace('-', '_')}"
            )
            out_file = os.path.join(output_dir, f"targeted_{ep_id}.txt")
            with open(out_file, "w", encoding="utf-8") as f:
                f.write(config)
            print(
                f"  • [{ep_id}] Cisco IOS/IOS-XE [{tier}] ({location}): "
                f"{num_rules} Rules Installed -> {out_file}"
            )

        elif vendor == "PALO_ALTO":
            pa_exporter = PaloAltoExporter(filtered_bundle)
            config = pa_exporter.generate_panos_set_commands()
            out_file = os.path.join(output_dir, f"targeted_{ep_id}.set")
            with open(out_file, "w", encoding="utf-8") as f:
                f.write(config)
            print(
                f"  • [{ep_id}] Palo Alto Networks [{tier}] ({location}): "
                f"{num_rules} Rules Installed -> {out_file}"
            )

        elif vendor == "AWS_SECURITY_GROUP":
            aws_exporter = AWSExporter(filtered_bundle)
            payload = aws_exporter.generate_security_group_ingress_payload(
                group_id=f"sg-{ep_id}", local_cidrs=local_cidrs
            )
            out_file = os.path.join(output_dir, f"targeted_{ep_id}.json")
            with open(out_file, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            print(
                f"  • [{ep_id}] AWS Security Groups [{tier}] ({location}): "
                f"{num_rules} Rules Installed -> {out_file}"
            )

        elif vendor == "AWS_NETWORK_FIREWALL":
            aws_exporter = AWSExporter(filtered_bundle)
            payload = aws_exporter.generate_network_firewall_rulegroup(
                rule_group_name=f"RG-{ep_id.upper()}"
            )
            out_file = os.path.join(output_dir, f"targeted_{ep_id}.json")
            with open(out_file, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            print(
                f"  • [{ep_id}] AWS Network Firewall [{tier}] ({location}): "
                f"{num_rules} Rules Installed -> {out_file}"
            )

        elif vendor == "AZURE_NSG":
            azure_exporter = AzureExporter(filtered_bundle)
            payload = azure_exporter.generate_nsg_security_rules_payload(
                local_cidrs=local_cidrs
            )
            out_file = os.path.join(output_dir, f"targeted_{ep_id}.json")
            with open(out_file, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            print(
                f"  • [{ep_id}] Azure NSG [{tier}] ({location}): "
                f"{num_rules} Rules Installed -> {out_file}"
            )

        elif vendor == "AZURE_FIREWALL":
            azure_exporter = AzureExporter(filtered_bundle)
            payload = azure_exporter.generate_azure_firewall_policy_payload()
            out_file = os.path.join(output_dir, f"targeted_{ep_id}.json")
            with open(out_file, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            print(
                f"  • [{ep_id}] Azure Firewall [{tier}] ({location}): "
                f"{num_rules} Rules Installed -> {out_file}"
            )

        else:
            raise ValueError(
                f"Unsupported enforcement point vendor '{vendor}' for '{ep_id}'"
            )

    # Step 4: NAT Compilation
    print("\n[Step 4] Compiling NAT Rules for Perimeter Gateways...")
    nat_exporter = NatExporter(bundle)
    cp_nat_script = nat_exporter.generate_checkpoint_nat_script()
    cp_nat_out_path = os.path.join(output_dir, "checkpoint_nat_rules.sh")
    with open(cp_nat_out_path, "w", encoding="utf-8") as f:
        f.write(cp_nat_script)

    nsxt_nat_json = nat_exporter.generate_nsxt_json_string(tier0_id="T0-GW-PROD")
    nsxt_nat_out_path = os.path.join(output_dir, "nsxt_nat_rules.json")
    with open(nsxt_nat_out_path, "w", encoding="utf-8") as f:
        f.write(nsxt_nat_json)
    print("  -> Generated Check Point & NSX-T Tier-0 Gateway NAT Rules.")

    # Step 5: Reverse Migration (Import Check Point -> Export to NSX-T)
    print("\n------------------------------------------------------------------")
    print("🔄 Composable Vendor Migration: Check Point ➔ VMware NSX-T")
    print("------------------------------------------------------------------")
    cp_sample_path = os.path.join(data_dir, "checkpoint_sample_rulebase.json")
    print(f"[Step 5] Ingesting Check Point Rulebase Export: {cp_sample_path}...")
    importer = CheckPointImporter(cp_sample_path)
    migrated_bundle = importer.parse()
    print(
        f"  -> Imported {len(migrated_bundle.networks)} Objects & "
        f"{len(migrated_bundle.rules)} Rules from Check Point."
    )

    migrated_nsxt_exporter = NSXTExporter(migrated_bundle)
    migrated_nsxt_json = migrated_nsxt_exporter.generate_json_string()
    migrated_nsxt_out_path = os.path.join(output_dir, "nsxt_migrated_from_checkpoint.json")
    with open(migrated_nsxt_out_path, "w", encoding="utf-8") as f:
        f.write(migrated_nsxt_json)
    print(f"  -> Generated Migrated NSX-T Policy: {migrated_nsxt_out_path}")

    print("\n==================================================================")
    print("✅ Full PoC with East-West & North-South Multi-Vendor Orchestration Completed!")
    print(f"All generated artifacts saved in: {output_dir}")
    print("==================================================================")


if __name__ == "__main__":
    current_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    run_orchestration(current_dir)
