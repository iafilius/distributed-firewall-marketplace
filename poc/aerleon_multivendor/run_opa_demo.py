#!/usr/bin/env python3
"""
Enterprise Network Security Governance & OPA Guardrails Demo
Showcases 6 diverse self-service connectivity scenarios, OPA evaluation,
Two-Tier Path Resolution, and real-time WebAssembly (.wasm) compilation.
"""

import os
import sys
import json

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from opa_evaluator import OpaGuardrailEvaluator
from topology_router import TopologyRouter

def run_demo():
    base_dir = os.path.dirname(__file__)
    rego_path = os.path.join(base_dir, "policies", "guardrails.rego")
    topology_path = os.path.join(base_dir, "data", "routing_topology.json")
    output_dir = os.path.join(base_dir, "output")
    os.makedirs(output_dir, exist_ok=True)

    print("================================================================================")
    print(" 🏛️  ENTERPRISE NETWORK GOVERNANCE & OPA GUARDRAILS DEMO")
    print("================================================================================")
    print(f" • Governance Rulebook (Rego): {os.path.basename(rego_path)}")
    print(f" • Topology Engine: {os.path.basename(topology_path)}")
    print("--------------------------------------------------------------------------------\n")

    evaluator = OpaGuardrailEvaluator(rego_path)
    router = TopologyRouter(topology_path)

    # 6 Rich Enterprise Demo Scenarios
    scenarios = [
        {
            "id": "DEMO-SCENARIO-01",
            "title": "Multi-Cloud Production Payment Flow (Compliant)",
            "request": {
                "request_id": "REQ-01",
                "consumer_app": "AP_BILLING_PROD",
                "consumer_zone": "ZONE_AWS_PROD",
                "provider_app": "AP_PAYMENT_PCI",
                "provider_zone": "ZONE_AZURE_PCI",
                "protocol": "TCP",
                "port": 443,
                "lease_duration_days": 90,
                "ticket_ref": "SEC-8921",
                "source_subnet": "10.100.1.0/24",
                "destination_cidr": "10.200.1.0/24"
            }
        },
        {
            "id": "DEMO-SCENARIO-02",
            "title": "Rogue Sandbox Breach Attempt (Forbidden Environment Crossing)",
            "request": {
                "request_id": "REQ-02",
                "consumer_app": "DEV_SANDBOX_EXPERIMENT",
                "consumer_zone": "ZONE_DEV_SANDBOX",
                "provider_app": "AP_PAYMENT_PCI",
                "provider_zone": "ZONE_AZURE_PCI",
                "protocol": "TCP",
                "port": 5432,
                "lease_duration_days": 5,
                "ticket_ref": "DEV-104",
                "source_subnet": "10.99.1.0/24",
                "destination_cidr": "10.200.1.0/24"
            }
        },
        {
            "id": "DEMO-SCENARIO-03",
            "title": "Insecure Cleartext Protocol Violation (Banned HTTP Port 80 in Core DC)",
            "request": {
                "request_id": "REQ-03",
                "consumer_app": "AP_CHECKOUT_WEB",
                "consumer_zone": "ZONE_AWS_PROD",
                "provider_app": "AP_SAP_CORE_BACKEND",
                "provider_zone": "ZONE_ONPREM_SAP_DC",
                "protocol": "TCP",
                "port": 80,
                "lease_duration_days": 30,
                "ticket_ref": "SEC-4412",
                "source_subnet": "10.100.2.0/24",
                "destination_cidr": "10.60.2.0/24"
            }
        },
        {
            "id": "DEMO-SCENARIO-04",
            "title": "Ephemeral Staging Testing Lease (Compliant Sandbox Intra-Zone)",
            "request": {
                "request_id": "REQ-04",
                "consumer_app": "DEV_BILLING_STAGING",
                "consumer_zone": "ZONE_DEV_SANDBOX",
                "provider_app": "DEV_PAYMENT_MOCK",
                "provider_zone": "ZONE_DEV_SANDBOX",
                "protocol": "TCP",
                "port": 8443,
                "lease_duration_days": 5,
                "ticket_ref": "DEV-552",
                "source_subnet": "10.99.1.0/24",
                "destination_cidr": "10.99.2.0/24"
            }
        },
        {
            "id": "DEMO-SCENARIO-05",
            "title": "Emergency Break-Glass Threat Isolation (Authenticated SOC Priority-0 Quarantine)",
            "auth_context": {
                "verified": True,
                "role": "secops-breakglass",
                "actor": "soc-oncall@enterprise.example",
            },
            "request": {
                "request_id": "REQ-05",
                "consumer_app": "INFECTED_HOST_ISOLATION",
                "consumer_zone": "ZONE_AWS_PROD",
                "provider_app": "ALL_TARGET_ZONES",
                "provider_zone": "ZONE_AWS_PROD",
                "protocol": "IP",
                "port": 0,
                "action": "DROP",
                "lease_duration_days": 1,
                "is_emergency_quarantine": True,
                "ticket_ref": "INCIDENT-0099",
                "source_subnet": "10.100.1.99/32",
                "destination_cidr": "0.0.0.0/0"
            }
        },
        {
            "id": "DEMO-SCENARIO-06",
            "title": "Spoofed Break-Glass Privilege Escalation Attempt (Blocked by Guardrail 6 RBAC)",
            "request": {
                "request_id": "REQ-06",
                "consumer_app": "UNPRIVILEGED_CALLER_APP",
                "consumer_zone": "ZONE_AWS_PROD",
                "provider_app": "ALL_TARGET_ZONES",
                "provider_zone": "ZONE_AWS_PROD",
                "protocol": "TCP",
                "port": 443,
                "action": "DROP",
                "lease_duration_days": 1,
                "is_emergency_quarantine": True,
                "auth_context": {
                    "verified": True,
                    "role": "secops-breakglass",
                    "actor": "spoofed-client@untrusted.example"
                },
                "ticket_ref": "INCIDENT-9999",
                "source_subnet": "10.100.1.50/32",
                "destination_cidr": "0.0.0.0/0"
            }
        }
    ]

    for item in scenarios:
        s_id = item["id"]
        title = item["title"]
        req = item["request"]

        print(f"▶ {s_id}: {title}")
        print(f"  • Request: {req['consumer_app']} ({req['consumer_zone']}) -> {req['provider_app']} ({req['provider_zone']}) [{req['protocol']}/{req['port']}]")
        if req.get("lease_duration_days"):
            print(f"  • Lease Duration: {req['lease_duration_days']} days | Ticket: {req.get('ticket_ref', 'None')}")

        # 1. Evaluate with OPA (trusted server-side auth_context injected separately from raw payload)
        decision = evaluator.evaluate(req, auth_context=item.get("auth_context"))

        if decision["allowed"]:
            status_badge = "✅ APPROVED (Compliant)" if not decision["is_emergency"] else "🚨 EMERGENCY OVERRIDE (Quarantine)"
            print(f"  • OPA Guardrail Verdict: {status_badge} ({decision['duration_ms']}ms)")
            
            # 2. Resolve Path & Enforcers via Topology Router
            src_zone = router.resolve_zone_for_ip(req["source_subnet"]) or "aws-eu-west-vpc"
            dst_zone = router.resolve_zone_for_ip(req["destination_cidr"]) or "azure-westeurope-vnet"
            
            if decision["is_emergency"]:
                # Emergency quarantine targets all enforcement points
                print(f"  • Two-Tier Path Enforcers: Injected across ALL {len(router.enforcement_points)} enforcement points (Priority-0 Overwrite)")
                for ep_id, ep_info in router.enforcement_points.items():
                    print(f"     -> [{ep_info.get('vendor', 'GENERIC')}] {ep_id} ({ep_info.get('tier', 'ALL')}) - {ep_info.get('location', '')}")
            else:
                ep_ids = router.find_enforcement_points_for_path(src_zone, dst_zone)
                if ep_ids:
                    print(f"  • Two-Tier Path Enforcers ({len(ep_ids)} traversed nodes):")
                    for ep_id in ep_ids:
                        ep_info = router.enforcement_points.get(ep_id, {})
                        print(f"     -> [{ep_info.get('vendor', 'GENERIC')}] {ep_id} ({ep_info.get('tier', 'GATEWAY')}) - {ep_info.get('location', '')}")
                else:
                    print("  • Two-Tier Path Enforcers: (Intra-Host / Local VPC East-West microsegmentation)")
        else:
            print(f"  • OPA Guardrail Verdict: 🚫 BLOCKED / REJECTED ({decision['duration_ms']}ms)")
            for violation in decision["violations"]:
                print(f"     ❌ {violation}")
            print("  • Result: 0 firewall rules generated. Switches & Firewalls remain 100% protected.")

        print("--------------------------------------------------------------------------------")

    print("\n⚡ COMPILING HIGH-SPEED OPA WEBASSEMBLY (.WASM) BUNDLE...")
    wasm_output = evaluator.compile_wasm(output_dir)
    wasm_size = os.path.getsize(wasm_output)
    print(f" ✅ Successfully generated: {wasm_output} ({wasm_size:,} bytes)")
    print(" 🚀 Ready for sub-millisecond (< 0.5ms) in-browser & Backstage in-process evaluation!\n")

if __name__ == "__main__":
    run_demo()
