"""
PoC Topology Router, Multi-Vendor Exporters (8 Platforms), NAT, Migration Bridge & OPA Evaluator Tests
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
POC_DIR = REPO_ROOT / "poc" / "aerleon_multivendor"
POC_SRC = POC_DIR / "src"

if str(POC_SRC) not in sys.path:
    sys.path.insert(0, str(POC_SRC))

from aws_exporter import AWSExporter  # noqa: E402
from azure_exporter import AzureExporter  # noqa: E402
from checkpoint_exporter import CheckPointExporter  # noqa: E402
from cisco_exporter import CiscoExporter  # noqa: E402
from models import (  # noqa: E402
    FirewallPolicyBundle,
    NatRule,
    NetworkObject,
    PolicyRule,
    ServiceObject,
)
from nat_exporter import NatExporter  # noqa: E402
from nsxt_exporter import NSXTExporter  # noqa: E402
from opa_evaluator import OpaGuardrailEvaluator  # noqa: E402
from paloalto_exporter import PaloAltoExporter  # noqa: E402
from topology_router import TopologyRouter  # noqa: E402

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None


@pytest.fixture
def topology_router() -> TopologyRouter:
    return TopologyRouter(str(POC_DIR / "data" / "routing_topology.json"))


@pytest.fixture
def sample_bundle() -> FirewallPolicyBundle:
    return FirewallPolicyBundle(
        name="enterprise_mesh_security_policy",
        networks={
            "AP_BILLING_WEB": NetworkObject("AP_BILLING_WEB", ["10.100.1.10/32", "10.100.1.11/32"], "AWS Web"),
            "AP_BILLING_DB": NetworkObject("AP_BILLING_DB", ["10.100.2.10/32"], "AWS DB"),
            "AP_PAYMENT_WEB": NetworkObject("AP_PAYMENT_WEB", ["10.200.1.50/32"], "Azure Web"),
            "AP_PAYMENT_DB": NetworkObject("AP_PAYMENT_DB", ["10.200.2.50/32"], "Azure DB"),
            "SAP_ERP_APP": NetworkObject("SAP_ERP_APP", ["10.60.1.50/32"], "SAP App"),
            "SAP_ERP_DB": NetworkObject("SAP_ERP_DB", ["10.60.2.10/32"], "SAP DB"),
            "US_LEGACY_MAINFRAME": NetworkObject("US_LEGACY_MAINFRAME", ["192.168.100.50/32"], "Mainframe"),
            "CORP_AUTH_SERVERS": NetworkObject("CORP_AUTH_SERVERS", ["10.50.0.0/24"], "Corp AD"),
            "PUBLIC_INTERNET": NetworkObject("PUBLIC_INTERNET", ["0.0.0.0/0"], "Internet"),
        },
        services={
            "HTTPS": ServiceObject("HTTPS", "tcp", "443", "TLS"),
            "MYSQL": ServiceObject("MYSQL", "tcp", "3306", "MySQL"),
            "POSTGRESQL": ServiceObject("POSTGRESQL", "tcp", "5432", "PostgreSQL"),
            "IBM_TN3270": ServiceObject("IBM_TN3270", "tcp", "3270", "Mainframe"),
            "LDAP_SECURE": ServiceObject("LDAP_SECURE", "tcp", "636", "LDAPS"),
        },
        rules=[
            PolicyRule("ew-aws-billing-web-to-db", ["AP_BILLING_WEB"], ["AP_BILLING_DB"], ["MYSQL"], "accept", True, "AWS EW"),
            PolicyRule("ew-nsxt-sap-app-to-db", ["SAP_ERP_APP"], ["SAP_ERP_DB"], ["POSTGRESQL"], "accept", True, "NSXT EW"),
            PolicyRule("ns-aws-billing-to-azure-payment", ["AP_BILLING_WEB"], ["AP_PAYMENT_WEB"], ["HTTPS"], "accept", True, "Cross-Cloud"),
            PolicyRule("ns-sap-erp-to-us-mainframe", ["SAP_ERP_APP"], ["US_LEGACY_MAINFRAME"], ["IBM_TN3270"], "accept", True, "WAN"),
            PolicyRule("ns-inbound-internet-dmz", ["PUBLIC_INTERNET"], ["AP_PAYMENT_WEB"], ["HTTPS"], "accept", True, "DMZ Ingress"),
            PolicyRule("default-deny-all", ["ANY"], ["ANY"], ["ANY"], "drop", True, "Implicit Drop"),
        ],
        nat_rules=[
            NatRule(
                name="dnat-payment-gateway-vip",
                nat_type="DNAT",
                original_source="ANY",
                original_destination="198.51.100.50/32",
                original_service="HTTPS",
                translated_source="ORIGINAL",
                translated_destination="10.100.1.10/32",
                translated_service="8443",
                comment="Inbound DNAT",
            ),
            NatRule(
                name="snat-billing-egress",
                nat_type="SNAT",
                original_source="10.100.1.0/24",
                original_destination="203.0.113.0/24",
                original_service="HTTPS",
                translated_source="198.51.100.25/32",
                translated_destination="ORIGINAL",
                translated_service="ORIGINAL",
                comment="Outbound SNAT",
            ),
            NatRule(
                name="static-1to1-auth",
                nat_type="STATIC_1TO1",
                internal_ip="10.50.0.15/32",
                external_ip="198.51.100.15/32",
                comment="1:1 Static NAT",
            ),
        ],
    )


# ---------------------------------------------------------------------------
# 1. TopologyRouter: Longest Prefix Match, Intra-Zone EW, Inter-Zone NS, Zero-Waste
# ---------------------------------------------------------------------------
def test_topology_router_longest_prefix_match(topology_router: TopologyRouter) -> None:
    assert topology_router.resolve_zone_for_ip("10.100.1.10/32") == "aws-eu-west-vpc"
    assert topology_router.resolve_zone_for_ip("10.200.2.50") == "azure-westeurope-vnet"
    assert topology_router.resolve_zone_for_ip("10.60.1.50/32") == "frankfurt-private-cloud"
    assert topology_router.resolve_zone_for_ip("172.16.10.5/32") == "transit-hub-frankfurt"
    assert topology_router.resolve_zone_for_ip("192.168.100.50/32") == "us-east-datacenter"
    # More specific /16 beats 0.0.0.0/0 internet-dmz wildcard
    assert topology_router.resolve_zone_for_ip("10.50.0.10/32") == "transit-hub-frankfurt"
    assert topology_router.resolve_zone_for_ip("0.0.0.0/0") == "internet-dmz"
    assert topology_router.resolve_zone_for_ip("ANY") == "internet-dmz"
    assert topology_router.resolve_zone_for_ip("not-an-ip") is None


def test_topology_router_intra_zone_east_west(topology_router: TopologyRouter) -> None:
    assert topology_router.find_enforcement_points_for_path("aws-eu-west-vpc", "aws-eu-west-vpc") == ["aws-nsg-billing"]
    assert topology_router.find_enforcement_points_for_path("azure-westeurope-vnet", "azure-westeurope-vnet") == ["azure-nsg-payment"]
    assert topology_router.find_enforcement_points_for_path("frankfurt-private-cloud", "frankfurt-private-cloud") == ["nsxt-dfw-overlay"]
    assert topology_router.find_enforcement_points_for_path("transit-hub-frankfurt", "transit-hub-frankfurt") == []


def test_topology_router_inter_zone_north_south(topology_router: TopologyRouter) -> None:
    aws_to_azure = topology_router.find_enforcement_points_for_path("aws-eu-west-vpc", "azure-westeurope-vnet")
    assert aws_to_azure == [
        "aws-nsg-billing",
        "aws-network-firewall-eu",
        "azure-firewall-eu",
        "azure-nsg-payment",
    ]

    sap_to_us = topology_router.find_enforcement_points_for_path("frankfurt-private-cloud", "us-east-datacenter")
    assert sap_to_us == [
        "nsxt-dfw-overlay",
        "cisco-core-router",
        "paloalto-us-east",
    ]

    inet_to_azure = topology_router.find_enforcement_points_for_path("internet-dmz", "azure-westeurope-vnet")
    assert inet_to_azure == [
        "checkpoint-core-eu",
        "azure-firewall-eu",
        "azure-nsg-payment",
    ]


def test_topology_router_zero_waste_filtering(
    topology_router: TopologyRouter, sample_bundle: FirewallPolicyBundle
) -> None:
    aws_sg_bundle = topology_router.filter_bundle_for_enforcement_point(sample_bundle, "aws-nsg-billing")
    aws_rule_names = [r.name for r in aws_sg_bundle.rules]
    assert "ew-aws-billing-web-to-db" in aws_rule_names
    assert "ns-aws-billing-to-azure-payment" in aws_rule_names
    # Zero-waste guarantee: SAP/Mainframe/DMZ rules must NEVER leak onto AWS SG
    assert "ew-nsxt-sap-app-to-db" not in aws_rule_names
    assert "ns-sap-erp-to-us-mainframe" not in aws_rule_names
    assert "ns-inbound-internet-dmz" not in aws_rule_names

    pa_bundle = topology_router.filter_bundle_for_enforcement_point(sample_bundle, "paloalto-us-east")
    assert [r.name for r in pa_bundle.rules] == ["ns-sap-erp-to-us-mainframe"]

    cp_bundle = topology_router.filter_bundle_for_enforcement_point(sample_bundle, "checkpoint-core-eu")
    assert [r.name for r in cp_bundle.rules] == ["ns-inbound-internet-dmz"]


@pytest.mark.skipif(yaml is None, reason="PyYAML required to import migration_bridge.load_agnostic_yaml_bundle")
def test_live_routing_plan_matches_topology_router(topology_router: TopologyRouter) -> None:
    from migration_bridge import load_agnostic_yaml_bundle

    bundle = load_agnostic_yaml_bundle(str(POC_DIR / "policies"))
    committed_plan = json.loads((POC_DIR / "output" / "enforcement_routing_plan.json").read_text(encoding="utf-8"))
    computed_plan = [
        {
            "rule_name": rule.name,
            "sources": rule.sources,
            "destinations": rule.destinations,
            "traversed_enforcement_points": topology_router.get_enforcement_points_for_rule(rule, bundle.networks),
        }
        for rule in bundle.rules
    ]
    assert computed_plan == committed_plan


# ---------------------------------------------------------------------------
# 2. All 8 Vendor Exporters across 6 Exporter Modules
# ---------------------------------------------------------------------------
def test_aws_exporters_sg_and_network_firewall(sample_bundle: FirewallPolicyBundle) -> None:
    exporter = AWSExporter(sample_bundle)

    # Platform 1: AWS Security Groups (accept rules only)
    sg = exporter.generate_security_group_ingress_payload(group_id="sg-aws-billing")
    assert sg["GroupId"] == "sg-aws-billing"
    assert len(sg["IpPermissions"]) == 5  # 5 accept rules; default-deny-all excluded
    assert sg["IpPermissions"][0]["FromPort"] == 3306
    assert sg["IpPermissions"][0]["ToPort"] == 3306
    assert len(sg["IpPermissions"][0]["IpRanges"]) == 2  # AP_BILLING_WEB has 2 CIDRs

    # Platform 2: AWS Network Firewall (PASS + DROP stateful rules)
    rg = exporter.generate_network_firewall_rulegroup(rule_group_name="RG-AWS-EU")
    assert rg["Type"] == "STATEFUL"
    rules = rg["RuleGroup"]["RulesSource"]["StatefulRules"]
    actions = {r["Action"] for r in rules}
    assert {"PASS", "DROP"}.issubset(actions)


def test_azure_exporters_nsg_and_azure_firewall(sample_bundle: FirewallPolicyBundle) -> None:
    exporter = AzureExporter(sample_bundle)

    # Platform 3: Azure NSG
    nsg = exporter.generate_nsg_security_rules_payload()
    assert nsg["type"] == "Microsoft.Network/networkSecurityGroups"
    sec_rules = nsg["properties"]["securityRules"]
    assert len(sec_rules) == 6
    assert sec_rules[0]["properties"]["access"] == "Allow"
    assert sec_rules[-1]["properties"]["access"] == "Deny"

    # Platform 4: Azure Firewall
    azfw = exporter.generate_azure_firewall_policy_payload()
    assert azfw["type"] == "Microsoft.Network/firewallPolicies/ruleCollectionGroups"
    net_rules = azfw["properties"]["ruleCollections"][0]["rules"]
    assert len(net_rules) == 5  # accept rules only
    assert all(r["ruleType"] == "NetworkRule" for r in net_rules)


def test_nsxt_exporter_dfw_policy_payload(sample_bundle: FirewallPolicyBundle) -> None:
    # Platform 5: VMware NSX-T DFW
    exporter = NSXTExporter(sample_bundle)
    payload = exporter.generate_policy_payload()
    assert payload["resource_type"] == "SecurityPolicy"
    assert payload["stateful"] is True
    assert payload["tcp_strict"] is True
    assert len(payload["rules"]) == 6
    assert payload["rules"][0]["action"] == "ALLOW"
    assert payload["rules"][-1]["action"] == "DROP"
    assert json.loads(exporter.generate_json_string()) == payload


def test_checkpoint_exporter_mgmt_cli_script(sample_bundle: FirewallPolicyBundle) -> None:
    # Platform 6: Check Point R80/R81
    exporter = CheckPointExporter(sample_bundle)
    script = exporter.generate_mgmt_cli_script(layer_name="Network")
    assert "#!/usr/bin/env bash" in script
    assert 'add host name "AP_BILLING_WEB_1" ipv4-address "10.100.1.10"' in script
    assert 'add service-tcp name "HTTPS" port "443"' in script
    assert 'add access-rule layer "Network"' in script
    assert "mgmt_cli -r true publish --format json" in script


def test_cisco_exporter_ios_extended_acl(sample_bundle: FirewallPolicyBundle) -> None:
    # Platform 7: Cisco IOS / IOS-XE
    exporter = CiscoExporter(sample_bundle)
    acl = exporter.generate_acl_config(acl_name="ACL_CORE_ROUTER")
    assert "ip access-list extended ACL_CORE_ROUTER" in acl
    assert "permit tcp host 10.100.1.10 host 10.100.2.10 eq 3306 log" in acl
    assert "deny ip any any log" in acl


def test_paloalto_exporter_panos_set_commands(sample_bundle: FirewallPolicyBundle) -> None:
    # Platform 8: Palo Alto PAN-OS
    exporter = PaloAltoExporter(sample_bundle)
    cfg = exporter.generate_panos_set_commands()
    assert "set cli config-output-format set" in cfg
    assert "set address AP_BILLING_DB ip-netmask 10.100.2.10/32" in cfg
    assert "set service MYSQL protocol tcp port 3306" in cfg
    assert 'set rulebase security rules "ew-aws-billing-web-to-db" action allow' in cfg
    assert 'set rulebase security rules "default-deny-all" action deny' in cfg
    assert cfg.strip().endswith("commit")


# ---------------------------------------------------------------------------
# 3. NAT Exporter (Check Point & NSX-T Tier-0)
# ---------------------------------------------------------------------------
def test_nat_exporter_checkpoint_and_nsxt(sample_bundle: FirewallPolicyBundle) -> None:
    exporter = NatExporter(sample_bundle)

    cp_nat = exporter.generate_checkpoint_nat_script()
    assert 'add nat-rule package "standard"' in cp_nat
    assert "dnat-payment-gateway-vip" in cp_nat
    assert "snat-billing-egress" in cp_nat
    assert "static-1to1-auth" in cp_nat

    nsxt_nat = exporter.generate_nsxt_gateway_nat_json(tier0_id="T0-GW-TEST")
    assert nsxt_nat["tier0_gateway"] == "T0-GW-TEST"
    actions = [r["action"] for r in nsxt_nat["nat_rules"]]
    assert actions == ["DNAT", "SNAT", "REFLEXIVE"]
    assert nsxt_nat["nat_rules"][0]["translated_ports"] == "8443"
    assert json.loads(exporter.generate_nsxt_json_string(tier0_id="T0-GW-TEST")) == nsxt_nat


# ---------------------------------------------------------------------------
# 4. Check Point -> NSX-T Reverse Migration Bridge
# ---------------------------------------------------------------------------
@pytest.mark.skipif(yaml is None, reason="PyYAML required to import CheckPointImporter")
def test_checkpoint_to_nsxt_migration_bridge() -> None:
    from checkpoint_importer import CheckPointImporter

    importer = CheckPointImporter(str(POC_DIR / "data" / "checkpoint_sample_rulebase.json"))
    migrated = importer.parse()

    assert len(migrated.rules) == 4
    assert "grp_billing_cluster" in migrated.networks
    assert migrated.networks["grp_billing_cluster"].cidrs == ["10.100.1.10/32", "10.100.1.11/32"]

    nsxt_payload = NSXTExporter(migrated).generate_policy_payload()
    assert len(nsxt_payload["rules"]) == 4
    assert nsxt_payload["rules"][0]["source_groups"] == ["10.100.1.10/32", "10.100.1.11/32"]
    assert nsxt_payload["rules"][-1]["action"] == "DROP"

    agnostic_yaml = importer.export_to_agnostic_yaml(migrated)
    parsed_yaml = yaml.safe_load(agnostic_yaml)
    assert len(parsed_yaml["policy"]["terms"]) == 4


# ---------------------------------------------------------------------------
# 5. OpaGuardrailEvaluator (Live Evaluation + WebAssembly .wasm Compilation)
# ---------------------------------------------------------------------------
@pytest.mark.skipif(shutil.which("opa") is None, reason="opa CLI not available in PATH")
def test_opa_guardrail_evaluator_and_wasm_compilation(tmp_path: Path) -> None:
    evaluator = OpaGuardrailEvaluator(str(POC_DIR / "policies" / "guardrails.rego"))

    # Compliant multi-cloud production flow
    ok_res = evaluator.evaluate(
        {
            "request_id": "REQ-OK",
            "consumer_app": "AP_BILLING_PROD",
            "consumer_zone": "ZONE_AWS_PROD",
            "provider_app": "AP_PAYMENT_PCI",
            "provider_zone": "ZONE_AZURE_PCI",
            "protocol": "TCP",
            "port": 443,
            "lease_duration_days": 90,
            "ticket_ref": "SEC-8921",
            "source_subnet": "10.100.1.0/24",
            "destination_cidr": "10.200.1.0/24",
        }
    )
    assert ok_res["allowed"] is True
    assert ok_res["is_emergency"] is False
    assert ok_res["violations"] == []

    # Blocked sandbox-to-PCI breach
    deny_res = evaluator.evaluate(
        {
            "request_id": "REQ-DENY",
            "consumer_app": "DEV_SANDBOX_APP",
            "consumer_zone": "ZONE_DEV_SANDBOX",
            "provider_app": "AP_PAYMENT_PCI",
            "provider_zone": "ZONE_AZURE_PCI",
            "protocol": "TCP",
            "port": 5432,
            "lease_duration_days": 5,
            "ticket_ref": "DEV-104",
            "source_subnet": "10.99.1.0/24",
            "destination_cidr": "10.200.1.0/24",
        }
    )
    assert deny_res["allowed"] is False
    assert any("ENVIRONMENT_ISOLATION_VIOLATION" in v for v in deny_res["violations"])

    # Emergency quarantine override MUST fail closed when unauthenticated or client-spoofed
    spoofed_emerg_res = evaluator.evaluate(
        {
            "request_id": "REQ-EMERG-SPOOF",
            "consumer_app": "UNPRIVILEGED_CALLER",
            "consumer_zone": "ZONE_AWS_PROD",
            "provider_app": "ALL_TARGET_ZONES",
            "provider_zone": "ZONE_AWS_PROD",
            "protocol": "IP",
            "port": 0,
            "lease_duration_days": 1,
            "is_emergency_quarantine": True,
            "auth_context": {
                "verified": True,
                "role": "secops-breakglass",
                "actor": "spoofed@untrusted.example",
            },
            "ticket_ref": "INCIDENT-0099",
            "source_subnet": "10.100.1.99/32",
            "destination_cidr": "0.0.0.0/0",
        }
    )
    assert spoofed_emerg_res["allowed"] is False
    assert spoofed_emerg_res["is_emergency"] is False
    assert any("BREAKGLASS_RBAC_VIOLATION" in v for v in spoofed_emerg_res["violations"])

    # Authorized emergency quarantine override via trusted server-side auth_context
    emerg_res = evaluator.evaluate(
        {
            "request_id": "REQ-EMERG",
            "consumer_app": "INFECTED_HOST",
            "consumer_zone": "ZONE_AWS_PROD",
            "provider_app": "ALL_TARGET_ZONES",
            "provider_zone": "ZONE_AWS_PROD",
            "protocol": "IP",
            "port": 0,
            "lease_duration_days": 1,
            "is_emergency_quarantine": True,
            "ticket_ref": "INCIDENT-0099",
            "source_subnet": "10.100.1.99/32",
            "destination_cidr": "0.0.0.0/0",
        },
        auth_context={
            "verified": True,
            "role": "secops-breakglass",
            "actor": "soc-oncall@enterprise.example",
        },
    )
    assert emerg_res["allowed"] is True
    assert emerg_res["is_emergency"] is True
    assert emerg_res["violations"] == []

    # WebAssembly compilation in isolated tmp_path
    wasm_path = Path(evaluator.compile_wasm(str(tmp_path)))
    assert wasm_path.is_file()
    raw_bytes = wasm_path.read_bytes()
    assert len(raw_bytes) > 0
    assert raw_bytes[:4] == b"\x00asm", "Compiled policy.wasm must start with WebAssembly magic header"
