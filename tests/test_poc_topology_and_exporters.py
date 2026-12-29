"""
PoC Topology Router, Multi-Vendor Exporters (8 Platforms), NAT, Migration Bridge & OPA Evaluator Tests
Covers all hardening invariants (C1-C11, H1-H7, M1-M6).
"""

from __future__ import annotations

import json
import shlex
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
# 1. TopologyRouter: LPM, Intra-Zone EW, Inter-Zone NS, C1, C2, H1, H2, M6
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


def test_topology_router_ipv6_safety_and_supernets_h1(topology_router: TopologyRouter) -> None:
    # H1: IPv6 bare host and CIDR must NEVER raise TypeError against IPv4 subnets
    assert topology_router.resolve_zone_for_ip("2001:db8::1") is None
    assert topology_router.resolve_zone_for_ip("2001:db8::/32") is None
    assert topology_router.resolve_zones_for_ip("2001:db8::1") == []

    # H1: Supernet 10.0.0.0/8 overlaps all 10.x zones
    covered = set(topology_router.resolve_zones_for_ip("10.0.0.0/8"))
    assert covered == {
        "aws-eu-west-vpc",
        "azure-westeurope-vnet",
        "frankfurt-private-cloud",
        "transit-hub-frankfurt",
        "us-east-datacenter",
    }
    # 0.0.0.0/0 continues to resolve cleanly to internet-dmz
    assert topology_router.resolve_zones_for_ip("0.0.0.0/0") == ["internet-dmz"]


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


def test_topology_router_global_any_and_single_side_internet_c1(
    topology_router: TopologyRouter, sample_bundle: FirewallPolicyBundle
) -> None:
    # C1: Explicit ANY -> ANY (default-deny-all) MUST target ALL 8 enforcement points
    default_deny = [r for r in sample_bundle.rules if r.name == "default-deny-all"][0]
    eps = topology_router.get_enforcement_points_for_rule(default_deny, sample_bundle.networks)
    assert eps == sorted(topology_router.enforcement_points.keys())
    assert len(eps) == 8

    # Single-side PUBLIC_INTERNET (0.0.0.0/0) routes only along aws -> internet-dmz path
    outbound_inet = PolicyRule(
        "ns-outbound-internet-https",
        ["AP_BILLING_WEB"],
        ["PUBLIC_INTERNET"],
        ["HTTPS"],
        "accept",
    )
    out_eps = topology_router.get_enforcement_points_for_rule(outbound_inet, sample_bundle.networks)
    assert out_eps == ["aws-network-firewall-eu", "aws-nsg-billing", "checkpoint-core-eu"]


def test_topology_router_airgapped_zones_and_integrity_c2_m6(tmp_path: Path) -> None:
    # C2: Disconnected / air-gapped zone must return [] (never hallucinate [src_ew, dst_ew])
    topo = {
        "description": "Airgapped Topology Test",
        "zones": {
            "zone-a": {"display_name": "Zone A", "subnets": ["10.1.0.0/16"], "east_west_enforcement": "ep-a"},
            "zone-b": {"display_name": "Zone B", "subnets": ["10.2.0.0/16"], "east_west_enforcement": "ep-b"},
            "airgap": {"display_name": "Airgap", "subnets": ["10.9.0.0/16"], "east_west_enforcement": "ep-airgap"},
        },
        "enforcement_points": {
            "ep-a": {"vendor": "AWS_SECURITY_GROUP", "tier": "EAST_WEST", "location": "A"},
            "ep-b": {"vendor": "AZURE_NSG", "tier": "EAST_WEST", "location": "B"},
            "ep-airgap": {"vendor": "VMWARE_NSXT", "tier": "EAST_WEST", "location": "Airgap"},
            "ep-transit": {"vendor": "CHECKPOINT", "tier": "NORTH_SOUTH", "location": "Core"},
        },
        "adjacencies": [
            {"from": "zone-a", "to": "zone-b", "enforcement_point": "ep-transit", "bidirectional": True}
        ],
    }
    topo_file = tmp_path / "airgap_topo.json"
    topo_file.write_text(json.dumps(topo), encoding="utf-8")
    router = TopologyRouter(str(topo_file))
    assert router.find_enforcement_points_for_path("zone-a", "airgap") == []
    assert router.find_enforcement_points_for_path("zone-a", "zone-b") == ["ep-a", "ep-transit", "ep-b"]

    # M6: Unknown east_west_enforcement raises ValueError
    bad_ew = json.loads(json.dumps(topo))
    bad_ew["zones"]["zone-a"]["east_west_enforcement"] = "nonexistent-ep"
    bad_ew_file = tmp_path / "bad_ew.json"
    bad_ew_file.write_text(json.dumps(bad_ew), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown east_west_enforcement"):
        TopologyRouter(str(bad_ew_file))

    # M6: Unknown adjacency zone or enforcement_point raises ValueError
    bad_adj = json.loads(json.dumps(topo))
    bad_adj["adjacencies"].append({"from": "zone-a", "to": "ghost-zone", "enforcement_point": "ep-transit"})
    bad_adj_file = tmp_path / "bad_adj.json"
    bad_adj_file.write_text(json.dumps(bad_adj), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown destination zone"):
        TopologyRouter(str(bad_adj_file))

    bad_adj_ep = json.loads(json.dumps(topo))
    bad_adj_ep["adjacencies"][0]["enforcement_point"] = "ghost-ep"
    bad_adj_ep_file = tmp_path / "bad_adj_ep.json"
    bad_adj_ep_file.write_text(json.dumps(bad_adj_ep), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown enforcement_point"):
        TopologyRouter(str(bad_adj_ep_file))


def test_topology_router_zero_waste_and_scoped_filtering_h2(
    topology_router: TopologyRouter, sample_bundle: FirewallPolicyBundle
) -> None:
    # Add a multi-zone rule to verify H2 scoping & network/service pruning
    multi_zone_rule = PolicyRule(
        "ns-global-auth-access",
        ["AP_BILLING_WEB", "AP_PAYMENT_WEB", "SAP_ERP_APP"],
        ["CORP_AUTH_SERVERS"],
        ["LDAP_SECURE"],
        "accept",
        True,
        "Auth",
    )
    bundle = FirewallPolicyBundle(
        name=sample_bundle.name,
        networks=dict(sample_bundle.networks),
        services=dict(sample_bundle.services),
        rules=list(sample_bundle.rules) + [multi_zone_rule],
    )

    aws_sg_bundle = topology_router.filter_bundle_for_enforcement_point(bundle, "aws-nsg-billing")
    aws_rule_names = [r.name for r in aws_sg_bundle.rules]
    assert "ew-aws-billing-web-to-db" in aws_rule_names
    assert "ns-aws-billing-to-azure-payment" in aws_rule_names
    assert "default-deny-all" in aws_rule_names
    assert "ns-global-auth-access" in aws_rule_names
    # Zero-waste guarantee: SAP/Mainframe/DMZ rules must NEVER leak onto AWS SG
    assert "ew-nsxt-sap-app-to-db" not in aws_rule_names
    assert "ns-sap-erp-to-us-mainframe" not in aws_rule_names
    assert "ns-inbound-internet-dmz" not in aws_rule_names

    # H2: Multi-zone rule MUST be scoped to ONLY AP_BILLING_WEB on aws-nsg-billing
    scoped_auth = [r for r in aws_sg_bundle.rules if r.name == "ns-global-auth-access"][0]
    assert scoped_auth.sources == ["AP_BILLING_WEB"]
    assert scoped_auth.destinations == ["CORP_AUTH_SERVERS"]
    # H2: Unused networks & services are pruned from filtered bundle
    assert "SAP_ERP_APP" not in aws_sg_bundle.networks
    assert "US_LEGACY_MAINFRAME" not in aws_sg_bundle.networks
    assert "IBM_TN3270" not in aws_sg_bundle.services
    assert "POSTGRESQL" not in aws_sg_bundle.services

    pa_bundle = topology_router.filter_bundle_for_enforcement_point(sample_bundle, "paloalto-us-east")
    assert [r.name for r in pa_bundle.rules] == ["ns-sap-erp-to-us-mainframe", "default-deny-all"]

    cp_bundle = topology_router.filter_bundle_for_enforcement_point(sample_bundle, "checkpoint-core-eu")
    assert [r.name for r in cp_bundle.rules] == ["ns-inbound-internet-dmz", "default-deny-all"]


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
    deny_entry = [e for e in computed_plan if e["rule_name"] == "default-deny-all"][0]
    assert len(deny_entry["traversed_enforcement_points"]) == 8


# ---------------------------------------------------------------------------
# 2. All 8 Vendor Exporters across 6 Exporter Modules (C3-C9, H3, H4, H7)
# ---------------------------------------------------------------------------
def test_aws_exporters_sg_and_network_firewall_c5_c6(sample_bundle: FirewallPolicyBundle) -> None:
    # Add range, icmp, and any services to exercise C5 & C6 fully
    rich_bundle = FirewallPolicyBundle(
        name="aws_rich",
        networks=dict(sample_bundle.networks),
        services={
            **sample_bundle.services,
            "HIGH_PORTS": ServiceObject("HIGH_PORTS", "tcp", "1024-2048", "Ephemeral Range"),
            "PING": ServiceObject("PING", "icmp", "any", "ICMP Echo"),
            "ALL_TRAFFIC": ServiceObject("ALL_TRAFFIC", "any", "any", "Any Protocol"),
        },
        rules=[
            *sample_bundle.rules,
            PolicyRule("allow-range-icmp-any", ["AP_BILLING_WEB"], ["AP_PAYMENT_WEB"], ["HIGH_PORTS", "PING", "ALL_TRAFFIC"], "accept", True, "Multi-proto"),
        ],
    )
    exporter = AWSExporter(rich_bundle)

    # Platform 1: AWS Security Groups (ingress + egress + warning on drop/reject)
    sg = exporter.generate_security_group_ingress_payload(
        group_id="sg-aws-billing", local_cidrs=["10.100.0.0/16"]
    )
    assert sg["GroupId"] == "sg-aws-billing"
    assert len(sg["IpPermissions"]) >= 1
    assert len(sg["IpPermissionsEgress"]) >= 1
    assert sg["SkippedNonAllowRules"][0]["rule_name"] == "default-deny-all"

    # Check port range, icmp (-1/-1), and any (IpProtocol="-1") in egress rules
    egress = sg["IpPermissionsEgress"]
    assert any(p["IpProtocol"] == "tcp" and p["FromPort"] == 1024 and p["ToPort"] == 2048 for p in egress)
    assert any(p["IpProtocol"] == "icmp" and p["FromPort"] == -1 and p["ToPort"] == -1 for p in egress)
    assert any(p["IpProtocol"] == "-1" and "FromPort" not in p for p in egress)

    # strict_allow_only raises ValueError on drop/reject
    with pytest.raises(ValueError, match="allow-only AWS Security Groups"):
        exporter.generate_security_group_ingress_payload(strict_allow_only=True)

    # Platform 2: AWS Network Firewall (C6: unique SIDs, Keyword/Settings RuleOptions, port range 1024:2048)
    rg = exporter.generate_network_firewall_rulegroup(rule_group_name="RG-AWS-EU")
    assert rg["Type"] == "STATEFUL"
    rules = rg["RuleGroup"]["RulesSource"]["StatefulRules"]
    actions = {r["Action"] for r in rules}
    assert {"PASS", "DROP"}.issubset(actions)

    # Every single stateful rule must have a strictly unique SID and valid Keyword/Settings schema
    sids = []
    for r in rules:
        opts = {o["Keyword"]: o["Settings"] for o in r["RuleOptions"]}
        assert "sid" in opts and len(opts["sid"]) == 1
        assert "msg" in opts and len(opts["msg"]) == 1
        sids.append(opts["sid"][0])
    assert len(sids) == len(set(sids)), "AWS Network Firewall SIDs MUST be 100% unique!"

    assert any(r["Header"]["DestinationPort"] == "1024:2048" for r in rules)
    assert any(r["Header"]["Protocol"] == "ICMP" and r["Header"]["DestinationPort"] == "ANY" for r in rules)
    assert any(r["Header"]["Protocol"] == "IP" and r["Header"]["DestinationPort"] == "ANY" for r in rules)


def test_azure_exporters_nsg_and_azure_firewall_c7_c8(sample_bundle: FirewallPolicyBundle) -> None:
    rich_bundle = FirewallPolicyBundle(
        name="azure_rich",
        networks=dict(sample_bundle.networks),
        services={
            **sample_bundle.services,
            "DNS_UDP": ServiceObject("DNS_UDP", "udp", "53", "DNS"),
            "ALL_PROTO": ServiceObject("ALL_PROTO", "any", "any", "Any"),
        },
        rules=[
            *sample_bundle.rules,
            PolicyRule("mixed-proto-rule", ["AP_PAYMENT_WEB"], ["CORP_AUTH_SERVERS"], ["HTTPS", "DNS_UDP"], "accept", True, "Mixed TCP+UDP"),
            PolicyRule("explicit-reject-rule", ["AP_BILLING_WEB"], ["AP_PAYMENT_DB"], ["ALL_PROTO"], "reject", True, "Block DB"),
        ],
    )
    exporter = AzureExporter(rich_bundle)

    # Platform 3: Azure NSG (C7)
    nsg = exporter.generate_nsg_security_rules_payload(local_cidrs=["10.200.0.0/16"])
    assert nsg["type"] == "Microsoft.Network/networkSecurityGroups"
    sec_rules = nsg["properties"]["securityRules"]
    names = [r["name"] for r in sec_rules]
    assert len(names) == len(set(names)), "NSG rule names must be unique"
    # Mixed TCP/UDP split into separate rules with unique protocols & priorities
    assert "mixed-proto-rule-tcp" in names
    assert "mixed-proto-rule-udp" in names
    mixed_tcp = [r for r in sec_rules if r["name"] == "mixed-proto-rule-tcp"][0]
    assert mixed_tcp["properties"]["direction"] == "Outbound"
    assert mixed_tcp["properties"]["protocol"] == "Tcp"
    # 0.0.0.0/0 (PUBLIC_INTERNET) uses singular sourceAddressPrefix="*"
    dmz_rule = [r for r in sec_rules if r["name"] == "ns-inbound-internet-dmz"][0]
    assert dmz_rule["properties"]["sourceAddressPrefix"] == "*"
    assert "sourceAddressPrefixes" not in dmz_rule["properties"]
    assert dmz_rule["properties"]["direction"] == "Inbound"
    # Wildcard port uses singular destinationPortRange="*"
    deny_rule = [r for r in sec_rules if r["name"].startswith("default-deny-all")][0]
    assert deny_rule["properties"]["destinationPortRange"] == "*"
    assert "destinationPortRanges" not in deny_rule["properties"]

    # Priority bounds check (> 4096 raises ValueError)
    huge_bundle = FirewallPolicyBundle(
        name="too_many",
        networks={"A": NetworkObject("A", ["10.0.0.1/32"])},
        services={"HTTPS": ServiceObject("HTTPS", "tcp", "443")},
        rules=[PolicyRule(f"r-{i}", ["A"], ["A"], ["HTTPS"], "accept") for i in range(410)],
    )
    with pytest.raises(ValueError, match="exceeds maximum allowed 4096"):
        AzureExporter(huge_bundle).generate_nsg_security_rules_payload()

    # Platform 4: Azure Firewall (C8: Deny collection at priority 500 + Allow at 1000, unique names, ["Any"])
    azfw = exporter.generate_azure_firewall_policy_payload()
    assert azfw["type"] == "Microsoft.Network/firewallPolicies/ruleCollectionGroups"
    collections = azfw["properties"]["ruleCollections"]
    assert len(collections) == 2
    deny_col, allow_col = collections[0], collections[1]
    assert deny_col["action"]["type"] == "Deny"
    assert deny_col["priority"] == 500
    assert allow_col["action"]["type"] == "Allow"
    assert allow_col["priority"] == 1000
    assert any(r["name"] == "explicit-reject-rule" and r["ipProtocols"] == ["Any"] for r in deny_col["rules"])
    assert any(r["name"] == "mixed-proto-rule-HTTPS" for r in allow_col["rules"])
    assert any(r["name"] == "mixed-proto-rule-DNS_UDP" for r in allow_col["rules"])


def test_nsxt_exporter_dfw_policy_payload_c9(sample_bundle: FirewallPolicyBundle) -> None:
    # Platform 5: VMware NSX-T DFW (C9)
    exporter = NSXTExporter(sample_bundle)
    payload = exporter.generate_policy_payload()
    assert payload["resource_type"] == "SecurityPolicy"
    assert payload["stateful"] is True
    assert payload["tcp_strict"] is True
    assert len(payload["rules"]) == 6
    assert payload["rules"][0]["action"] == "ALLOW"
    assert payload["rules"][-1]["action"] == "DROP"
    assert json.loads(exporter.generate_json_string()) == payload

    # Companion groups & services exist and use /infra/... paths (NOT /policy/api/v1/...)
    group_paths = {g["path"] for g in payload["groups"]}
    svc_paths = {s["path"] for s in payload["services"]}
    assert "/infra/domains/default/groups/ap-billing-web" in group_paths
    assert "/infra/services/mysql" in svc_paths
    assert all(not p.startswith("/policy/api/v1/") for p in svc_paths)

    r0 = payload["rules"][0]
    assert r0["source_groups"] == ["/infra/domains/default/groups/ap-billing-web"]
    assert r0["services"] == ["/infra/services/mysql"]
    # Explicit non-global Applied-To scope
    assert r0["scope"] == [
        "/infra/domains/default/groups/ap-billing-web",
        "/infra/domains/default/groups/ap-billing-db",
    ]
    assert payload["scope"] != ["ANY"]

    # Rule ID sanitization & fail-closed on unknown action
    bad_action_bundle = FirewallPolicyBundle(
        name="Bad Policy!!",
        networks={"A": NetworkObject("A", ["10.0.0.1/32"])},
        services={"HTTPS": ServiceObject("HTTPS", "tcp", "443")},
        rules=[PolicyRule("Weird Rule #1!", ["A"], ["A"], ["HTTPS"], "teleport")],
    )
    with pytest.raises(ValueError, match="Unsupported NSX-T action"):
        NSXTExporter(bad_action_bundle).generate_policy_payload()


def test_checkpoint_exporter_groups_quoting_and_syntax_c3_c4_h7(sample_bundle: FirewallPolicyBundle) -> None:
    # Platform 6: Check Point R80/R81 (C3, C4, H7)
    exporter = CheckPointExporter(sample_bundle)
    script = exporter.generate_mgmt_cli_script(layer_name="Network")
    assert "#!/usr/bin/env bash" in script
    assert "add host name AP_BILLING_WEB_1 ipv4-address 10.100.1.10" in script
    assert "add host name AP_BILLING_WEB_2 ipv4-address 10.100.1.11" in script
    # C3: Multi-CIDR group emitted!
    assert "add group name AP_BILLING_WEB members.1 AP_BILLING_WEB_1 members.2 AP_BILLING_WEB_2" in script
    assert "add service-tcp name HTTPS port 443" in script
    assert "add access-rule layer Network" in script
    assert "mgmt_cli -r true publish --format json" in script

    # C4 & H7: Shell injection neutralization, bare IP, multi-source indexed args, 0.0.0.0/0 -> Any
    malicious = FirewallPolicyBundle(
        name="pol\nrm -rf /",
        networks={
            "BARE_HOST": NetworkObject("BARE_HOST", ["10.1.2.3"], 'bad "$(id)" `whoami`\nrm -rf /'),
            "NET_TWO": NetworkObject("NET_TWO", ["10.1.2.0/24"], "net2"),
        },
        services={
            "RANGE_UDP": ServiceObject("RANGE_UDP", "udp", "1024-2048", "UDP range"),
            "PING": ServiceObject("PING", "icmp", "any", "ICMP"),
        },
        rules=[
            PolicyRule(
                'rule"; echo pwned\nwhoami',
                ["BARE_HOST", "NET_TWO"],
                ["0.0.0.0/0"],
                ["RANGE_UDP", "PING"],
                "reject",
                False,
                "comment $(touch /tmp/pwn)",
            )
        ],
    )
    safe_script = CheckPointExporter(malicious).generate_mgmt_cli_script(layer_name="Net; rm -rf /")
    # Every mgmt_cli line must parse cleanly into tokens with zero raw newline/command injection
    mgmt_lines = [line for line in safe_script.splitlines() if line.startswith("mgmt_cli ")]
    assert len(mgmt_lines) == 6  # 2 nets + 2 svcs + 1 rule + publish
    rule_line = [line for line in mgmt_lines if "add access-rule" in line][0]
    tokens = shlex.split(rule_line)
    assert "source.1" in tokens and "source.2" in tokens
    assert "destination" in tokens and tokens[tokens.index("destination") + 1] == "Any"
    assert "service.1" in tokens and "service.2" in tokens
    assert tokens[tokens.index("action") + 1] == "Reject"
    # Verify injection text stayed inside quoted string tokens, never as separate shell commands
    assert not any(line.strip().startswith("rm -rf") or line.strip().startswith("whoami") for line in safe_script.splitlines())


def test_cisco_exporter_ranges_failclosed_and_remarks_h3_h4_h7(sample_bundle: FirewallPolicyBundle) -> None:
    # Platform 7: Cisco IOS / IOS-XE
    exporter = CiscoExporter(sample_bundle)
    acl = exporter.generate_acl_config(acl_name="ACL_CORE_ROUTER")
    assert "ip access-list extended ACL_CORE_ROUTER" in acl
    assert "permit tcp host 10.100.1.10 host 10.100.2.10 eq 3306 log" in acl
    assert "deny ip any any log" in acl

    # Port range, ICMP, remark truncation <= 100 chars and newline stripping
    long_comment = "A" * 150 + "\npermit ip any any"
    rich = FirewallPolicyBundle(
        name="cisco_rich",
        networks={"SRC": NetworkObject("SRC", ["10.1.1.0/24"]), "DST": NetworkObject("DST", ["10.2.2.2/32"])},
        services={
            "APP_RANGE": ServiceObject("APP_RANGE", "tcp", "1024-2048"),
            "PING": ServiceObject("PING", "icmp", "any"),
        },
        rules=[PolicyRule("r-range", ["SRC"], ["DST"], ["APP_RANGE", "PING"], "accept", False, long_comment)],
    )
    rich_acl = CiscoExporter(rich).generate_acl_config()
    assert "permit tcp 10.1.1.0 0.0.0.255 host 10.2.2.2 range 1024 2048" in rich_acl
    assert "permit icmp 10.1.1.0 0.0.0.255 host 10.2.2.2" in rich_acl
    remark_lines = [line for line in rich_acl.splitlines() if line.startswith(" remark ")]
    assert len(remark_lines) == 1
    assert len(remark_lines[0].removeprefix(" remark ")) <= 100
    assert "permit ip any any" not in rich_acl

    # Fail-closed on unresolved service, unresolved network, and IPv6
    bad_svc = FirewallPolicyBundle(
        name="bad_svc",
        networks={"SRC": NetworkObject("SRC", ["10.1.1.1/32"])},
        services={},
        rules=[PolicyRule("r1", ["SRC"], ["SRC"], ["UNKNOWN_SVC"], "accept")],
    )
    with pytest.raises(ValueError, match="Unresolved service"):
        CiscoExporter(bad_svc).generate_acl_config()

    bad_net = FirewallPolicyBundle(
        name="bad_net",
        networks={},
        services={"HTTPS": ServiceObject("HTTPS", "tcp", "443")},
        rules=[PolicyRule("r1", ["UNKNOWN_NET"], ["ANY"], ["HTTPS"], "accept")],
    )
    with pytest.raises(ValueError, match="Unresolved or invalid network"):
        CiscoExporter(bad_net).generate_acl_config()

    ipv6_bundle = FirewallPolicyBundle(
        name="v6",
        networks={"V6": NetworkObject("V6", ["2001:db8::1/128"])},
        services={"HTTPS": ServiceObject("HTTPS", "tcp", "443")},
        rules=[PolicyRule("r1", ["V6"], ["ANY"], ["HTTPS"], "accept")],
    )
    with pytest.raises(ValueError, match="IPv6"):
        CiscoExporter(ipv6_bundle).generate_acl_config()


def test_paloalto_exporter_groups_unbracketed_any_and_reject_c3_h7(sample_bundle: FirewallPolicyBundle) -> None:
    # Platform 8: Palo Alto PAN-OS
    rich = FirewallPolicyBundle(
        name=sample_bundle.name,
        networks=dict(sample_bundle.networks),
        services={
            **sample_bundle.services,
            "PORT_RANGE": ServiceObject("PORT_RANGE", "tcp", "1024-2048", 'Range "quoted"\nline2'),
        },
        rules=[
            *sample_bundle.rules,
            PolicyRule("reject-rule", ["AP_BILLING_WEB"], ["PUBLIC_INTERNET"], ["PORT_RANGE"], "reject", True, 'Reject "bad"\nnext'),
        ],
    )
    cfg = PaloAltoExporter(rich).generate_panos_set_commands()
    assert "set cli config-output-format set" in cfg
    assert "set address AP_BILLING_DB ip-netmask 10.100.2.10/32" in cfg
    # C3: Multi-CIDR address-group emitted!
    assert "set address-group AP_BILLING_WEB static [ AP_BILLING_WEB_1 AP_BILLING_WEB_2 ]" in cfg
    assert "set service PORT_RANGE protocol tcp port 1024-2048" in cfg
    # Unbracketed 'any' (never '[ any ]') and 0.0.0.0/0 -> any
    assert "[ any ]" not in cfg
    assert 'set rulebase security rules "default-deny-all" source any' in cfg
    assert 'set rulebase security rules "reject-rule" destination any' in cfg
    assert 'set rulebase security rules "reject-rule" action reset-both' in cfg
    assert '\\"bad\\"' in cfg
    assert cfg.strip().endswith("commit")


# ---------------------------------------------------------------------------
# 3. NAT Exporter (Check Point & NSX-T Tier-0) (C4, C11)
# ---------------------------------------------------------------------------
def test_nat_exporter_checkpoint_and_nsxt_c4_c11(sample_bundle: FirewallPolicyBundle) -> None:
    # Add DNAT with explicit original_source to verify propagation
    nat_bundle = FirewallPolicyBundle(
        name=sample_bundle.name,
        nat_rules=[
            NatRule(
                name="dnat-restricted",
                nat_type="DNAT",
                original_source="203.0.113.10/32",
                original_destination="198.51.100.50/32",
                original_service="HTTPS",
                translated_source="ORIGINAL",
                translated_destination="10.100.1.10/32",
                translated_service="8443",
                comment='Inbound "VIP" $(id)\nrm -rf /',
            ),
            *sample_bundle.nat_rules[1:],
        ],
    )
    exporter = NatExporter(nat_bundle)

    cp_nat = exporter.generate_checkpoint_nat_script()
    assert "add nat-rule package standard" in cp_nat
    # Propagates original_source & original_service on DNAT
    assert "original-source 203.0.113.10" in cp_nat
    assert "original-service HTTPS" in cp_nat
    # Emits method hide for SNAT
    assert "name snat-billing-egress method hide" in cp_nat
    # Emits bidirectional rules for STATIC_1TO1
    assert "static-1to1-auth-outbound" in cp_nat
    assert "static-1to1-auth-inbound" in cp_nat
    # No unquoted shell injection line
    assert not any(line.strip().startswith("rm -rf") for line in cp_nat.splitlines())

    nsxt_nat = exporter.generate_nsxt_gateway_nat_json(tier0_id="T0-GW-TEST")
    assert nsxt_nat["tier0_gateway"] == "T0-GW-TEST"
    rules = nsxt_nat["nat_rules"]
    assert [r["action"] for r in rules] == ["DNAT", "SNAT", "REFLEXIVE"]
    # Policy API field alignment (source_network, destination_network, service, description)
    assert rules[0]["source_network"] == "203.0.113.10"
    assert rules[0]["destination_network"] == "198.51.100.50"
    assert rules[0]["service"] == "/infra/services/https"
    assert rules[0]["translated_ports"] == "8443"
    assert "description" in rules[0] and "comments" not in rules[0]
    assert rules[1]["service"] == "/infra/services/https"
    assert json.loads(exporter.generate_nsxt_json_string(tier0_id="T0-GW-TEST")) == nsxt_nat

    # Wildcard ANY omitted in NSX-T NAT JSON
    default_nsxt_nat = NatExporter(sample_bundle).generate_nsxt_gateway_nat_json()
    assert "source_network" not in default_nsxt_nat["nat_rules"][0]

    # Unknown nat_type raises ValueError in both exporters
    bad_nat = FirewallPolicyBundle(
        name="bad_nat",
        nat_rules=[NatRule(name="bad", nat_type="UNKNOWN_NAT")],
    )
    with pytest.raises(ValueError, match="Unsupported NAT type"):
        NatExporter(bad_nat).generate_checkpoint_nat_script()
    with pytest.raises(ValueError, match="Unsupported NAT type"):
        NatExporter(bad_nat).generate_nsxt_gateway_nat_json()


# ---------------------------------------------------------------------------
# 4. Check Point -> NSX-T Reverse Migration & Bridge Hardening (C10, H5, H6, M4)
# ---------------------------------------------------------------------------
@pytest.mark.skipif(yaml is None, reason="PyYAML required to import CheckPointImporter")
def test_checkpoint_to_nsxt_migration_bridge_and_hardening_c10_h5(tmp_path: Path) -> None:
    from checkpoint_importer import CheckPointImporter

    importer = CheckPointImporter(str(POC_DIR / "data" / "checkpoint_sample_rulebase.json"))
    migrated = importer.parse()

    assert len(migrated.rules) == 4
    assert "grp_billing_cluster" in migrated.networks
    assert migrated.networks["grp_billing_cluster"].cidrs == ["10.100.1.10/32", "10.100.1.11/32"]

    nsxt_payload = NSXTExporter(migrated).generate_policy_payload()
    assert len(nsxt_payload["rules"]) == 4
    assert nsxt_payload["rules"][0]["source_groups"] == [
        "/infra/domains/default/groups/grp-billing-cluster"
    ]
    billing_grp = [g for g in nsxt_payload["groups"] if g["id"] == "grp-billing-cluster"][0]
    assert billing_grp["expression"][0]["ip_addresses"] == ["10.100.1.10/32", "10.100.1.11/32"]
    assert nsxt_payload["rules"][-1]["action"] == "DROP"

    agnostic_yaml = importer.export_to_agnostic_yaml(migrated)
    parsed_yaml = yaml.safe_load(agnostic_yaml)
    assert len(parsed_yaml["policy"]["terms"]) == 4

    # C10: Negated criteria fail closed with NotImplementedError
    negated_export = {
        "name": "Negated_Test",
        "objects": {"hosts": [], "networks": [], "groups": [], "services-tcp": []},
        "rulebase": [
            {
                "rule-number": 1,
                "name": "Negated_Rule",
                "enabled": True,
                "source": ["Any"],
                "source-negate": True,
                "destination": ["Any"],
                "service": ["Any"],
                "action": "Accept",
            }
        ],
    }
    neg_file = tmp_path / "negated.json"
    neg_file.write_text(json.dumps(negated_export), encoding="utf-8")
    with pytest.raises(NotImplementedError, match="Negated rule criteria"):
        CheckPointImporter(str(neg_file)).parse()

    # H5: Nested groups, UDP/ICMP services, track: None, disabled logging -> "none" (NOT "syslog"), sanitized names
    nested_export = {
        "name": "Nested_Test",
        "objects": {
            "hosts": [{"name": "h1", "ipv4-address": "10.1.1.1"}],
            "networks": [],
            "groups": [
                {"name": "g_parent", "members": ["g_child"]},
                {"name": "g_child", "members": ["h1"]},
            ],
            "services-tcp": [],
            "services-udp": [{"name": "svc_dns", "port": "53"}],
            "services-icmp": [{"name": "svc_ping"}],
        },
        "rulebase": [
            {
                "rule-number": 1,
                "name": "Allow UDP & ICMP (No Track)!",
                "enabled": True,
                "source": ["g_parent"],
                "destination": ["Any"],
                "service": ["svc_dns", "svc_ping"],
                "action": "Accept",
                "track": None,
            }
        ],
    }
    nested_file = tmp_path / "nested.json"
    nested_file.write_text(json.dumps(nested_export), encoding="utf-8")
    imp = CheckPointImporter(str(nested_file))
    nested_bundle = imp.parse()
    assert nested_bundle.networks["g_parent"].cidrs == ["10.1.1.1/32"]
    assert nested_bundle.services["svc_dns"].protocol == "udp"
    assert nested_bundle.services["svc_ping"].protocol == "icmp"
    assert nested_bundle.rules[0].logging is False
    exported = yaml.safe_load(imp.export_to_agnostic_yaml(nested_bundle))
    assert exported["policy"]["terms"][0]["logging"] == "none"
    assert exported["policy"]["terms"][0]["name"] == "allow-udp-icmp-no-track"

    # H5: Cyclic groups fail with ValueError
    cyclic_export = {
        "name": "Cyclic_Test",
        "objects": {
            "hosts": [],
            "networks": [],
            "groups": [
                {"name": "g_a", "members": ["g_b"]},
                {"name": "g_b", "members": ["g_a"]},
            ],
        },
        "rulebase": [],
    }
    cyclic_file = tmp_path / "cyclic.json"
    cyclic_file.write_text(json.dumps(cyclic_export), encoding="utf-8")
    with pytest.raises(ValueError, match="Circular Check Point group reference"):
        CheckPointImporter(str(cyclic_file)).parse()


@pytest.mark.skipif(yaml is None, reason="PyYAML required to test migration_bridge")
def test_migration_bridge_yaml_guards_and_unknown_vendor_h6_m4(tmp_path: Path) -> None:
    from migration_bridge import load_agnostic_yaml_bundle, run_orchestration

    # Empty YAML files do not crash
    empty_dir = tmp_path / "empty_policies"
    empty_dir.mkdir()
    for fname in ("networks.yaml", "services.yaml", "policies.yaml", "nat_policies.yaml"):
        (empty_dir / fname).write_text("", encoding="utf-8")
    empty_bundle = load_agnostic_yaml_bundle(str(empty_dir))
    assert empty_bundle.rules == []

    # logging: syslog -> True, logging: none -> False; explicit None on port / translated_service guarded
    edge_dir = tmp_path / "edge_policies"
    edge_dir.mkdir()
    (edge_dir / "services.yaml").write_text(
        "services:\n  ICMP_ALL:\n    protocol: icmp\n    port: null\n", encoding="utf-8"
    )
    (edge_dir / "policies.yaml").write_text(
        "policy:\n  header:\n    name: test_pol\n  terms:\n"
        "    - name: r-syslog\n      source: [ANY]\n      destination: [ANY]\n      service: [ANY]\n      action: accept\n      logging: syslog\n"
        "    - name: r-none\n      source: [ANY]\n      destination: [ANY]\n      service: [ANY]\n      action: drop\n      logging: none\n",
        encoding="utf-8",
    )
    (edge_dir / "nat_policies.yaml").write_text(
        "nat_rules:\n  - name: nat-null-svc\n    type: DNAT\n    original_destination: 198.51.100.1/32\n"
        "    translated_destination: 10.0.0.1/32\n    translated_service: null\n",
        encoding="utf-8",
    )
    edge_bundle = load_agnostic_yaml_bundle(str(edge_dir))
    assert edge_bundle.services["ICMP_ALL"].port == "any"
    assert edge_bundle.rules[0].logging is True
    assert edge_bundle.rules[1].logging is False
    assert edge_bundle.nat_rules[0].translated_service == "ORIGINAL"

    # Unknown vendor in run_orchestration raises ValueError
    bad_base = tmp_path / "bad_base"
    (bad_base / "policies").mkdir(parents=True)
    (bad_base / "data").mkdir(parents=True)
    (bad_base / "data" / "routing_topology.json").write_text(
        json.dumps(
            {
                "description": "Bad vendor test",
                "zones": {"z1": {"display_name": "Z1", "subnets": ["10.0.0.0/24"]}},
                "enforcement_points": {
                    "ep1": {"vendor": "MYSTERY_FW", "tier": "NORTH_SOUTH", "location": "Lab"}
                },
                "adjacencies": [],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Unsupported enforcement point vendor"):
        run_orchestration(str(bad_base))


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
            "action": "DROP",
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

    # Authorized emergency quarantine override via trusted server-side auth_context (DROP-only quarantine)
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
            "action": "DROP",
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
