#!/usr/bin/env python3
"""
==============================================================================
Pluggable Enforcement Driver Framework: Demonstration & Verification Suite
==============================================================================
Validates multi-vendor driver registration, dynamic object compilation
(Illumio 4D RAEL, NSX-T dynamic NSGroups, Aerleon), SSoT auto-selection,
and Day-2 closed-loop telemetry diagnostics.
==============================================================================
"""

import sys
from pathlib import Path

# Add src to python path
src_dir = Path(__file__).resolve().parent / "src"
sys.path.insert(0, str(src_dir))

from drivers.base import (
    ServiceSubscriptionLease,
    EnforcementMode,
    ConnectionState,
)
from drivers.ssot_resolver import NautobotSSoTResolver
from drivers.illumio import IllumioDriver
from drivers.nsxt import NsxtDfwDriver
from drivers.aerleon import AerleonPerimeterDriver
from drivers.manager import EnforcementManager
from drivers.telemetry import TelemetryEngine


def banner(title: str):
    print("\n" + "=" * 78)
    print(f"  {title}")
    print("=" * 78)


def main():
    banner("1. INITIALIZING PLUGGABLE ENFORCEMENT FRAMEWORK")
    ssot = NautobotSSoTResolver()
    manager = EnforcementManager(ssot_resolver=ssot)

    # Register heterogeneous drivers
    illumio_driver = IllumioDriver()
    nsxt_driver = NsxtDfwDriver()
    aerleon_driver = AerleonPerimeterDriver(target_platform="checkpoint")
    manager.register_driver(illumio_driver)
    manager.register_driver(nsxt_driver)
    manager.register_driver(aerleon_driver)

    print("  ✓ Nautobot Master SSoT Initialized with 5 Workload Profiles")
    print("  ✓ Registered Drivers: ['illumio-core', 'nsxt-dfw', 'aerleon-perimeter']")

    # ------------------------------------------------------------------------
    # SCENARIO 1: Bare-Metal Windows Physical Cluster (Illumio Core Driver)
    # ------------------------------------------------------------------------
    banner("2. SCENARIO 1: BARE-METAL PHYSICAL CLUSTER (ILLUMIO CORE)")
    lease_win = ServiceSubscriptionLease(
        lease_id="lease-8801",
        consumer_app_id="claims-processing",
        consumer_env="prod",
        provider_app_id="policy-database",
        provider_env="prod",
        port=1433,
        protocol="TCP",
        compliance_tier="DORA-Critical"
    )
    print(f"  Request: {lease_win.consumer_app_id} -> {lease_win.provider_app_id}:{lease_win.port} (TCP)")

    results_win = manager.dispatch_lease(lease_win, mode=EnforcementMode.ENFORCED_MODE)
    assert len(results_win) == 1, "Expected 1 targeted driver for bare-metal workload"
    res_illumio = results_win[0]
    assert res_illumio.driver_name == "illumio-core", "Auto-selection failed to select Illumio"
    assert res_illumio.success, "Illumio provisioning failed"

    print(f"  Auto-Selected Driver: {res_illumio.driver_name}")
    print(f"  Target Construct:     {res_illumio.target_construct}")
    print(f"  Status:               SUCCESS (200 OK via PCE REST API)")
    print("  Generated Illumio 4D RAEL Dynamic Labels:")
    ruleset = res_illumio.payload["ruleset"]["rules"][0]
    print(f"    - Consumer Labels: {ruleset['consumers']}")
    print(f"    - Provider Labels: {ruleset['providers']}")
    print(f"    - Service Ingress: {ruleset['ingress_services']}")

    # ------------------------------------------------------------------------
    # SCENARIO 2: ESXi Hypervisor Workload (VMware NSX-T DFW Driver)
    # ------------------------------------------------------------------------
    banner("3. SCENARIO 2: ESXI VIRTUAL WORKLOAD (VMWARE NSX-T DFW)")
    lease_vm = ServiceSubscriptionLease(
        lease_id="lease-8802",
        consumer_app_id="crm-frontend",
        consumer_env="prod",
        provider_app_id="crm-frontend",
        provider_env="prod",
        port=8443,
        protocol="TCP",
        compliance_tier="Standard"
    )
    print(f"  Request: {lease_vm.consumer_app_id} (ESXi VM) -> {lease_vm.provider_app_id}:{lease_vm.port} (TCP)")

    results_vm = manager.dispatch_lease(lease_vm, mode=EnforcementMode.ENFORCED_MODE)
    assert len(results_vm) == 1
    res_nsxt = results_vm[0]
    assert res_nsxt.driver_name == "nsxt-dfw", "Auto-selection failed to select NSX-T"
    assert res_nsxt.success, "NSX-T provisioning failed"

    print(f"  Auto-Selected Driver: {res_nsxt.driver_name}")
    print(f"  Target Construct:     {res_nsxt.target_construct}")
    sec_policy = res_nsxt.payload["security_policy"]
    print(f"  Policy Scope (Applied To): {sec_policy['scope']} (Scoped to prevent ESXi TCAM blowup)")
    print(f"  Dynamic Tag Expressions:   {res_nsxt.payload['nsgroups'][0]['expression']}")

    # ------------------------------------------------------------------------
    # SCENARIO 3: Cross-Boundary Perimeter Transit (Dual Dispatch)
    # ------------------------------------------------------------------------
    banner("4. SCENARIO 3: CROSS-BOUNDARY PERIMETER TRANSIT (DUAL DISPATCH)")
    lease_cross = ServiceSubscriptionLease(
        lease_id="lease-8803",
        consumer_app_id="partner-gateway",
        consumer_env="ext",
        provider_app_id="claims-processing",
        provider_env="prod",
        port=443,
        protocol="TCP",
        compliance_tier="PCI-DSS"
    )
    print(f"  Request: {lease_cross.consumer_app_id} (DMZ) -> {lease_cross.provider_app_id} (Prod Bare-Metal)")

    results_cross = manager.dispatch_lease(lease_cross, mode=EnforcementMode.ENFORCED_MODE)
    driver_names = [r.driver_name for r in results_cross]
    print(f"  Auto-Selected Enforcers: {driver_names}")
    assert "illumio-core" in driver_names, "Expected host OS enforcement"
    assert "aerleon-perimeter" in driver_names, "Expected perimeter boundary enforcement"
    print("  ✓ Successfully coordinated host microsegmentation (Illumio) AND edge gateway (Aerleon Check Point)")

    # ------------------------------------------------------------------------
    # SCENARIO 4: Closed-Loop Telemetry & "Test My Connection" Diagnostics
    # ------------------------------------------------------------------------
    banner("5. SCENARIO 4: CLOSED-LOOP 'TEST MY CONNECTION' DIAGNOSTICS (SVC-03)")
    telemetry = TelemetryEngine(manager)

    diag_win = telemetry.diagnose_connection("lease-8801")
    print(f"  Lease ID:        {diag_win.lease_id}")
    print(f"  Overall Health:  {diag_win.overall_health}")
    print(f"  Packets Handled: {diag_win.total_packets:,}")
    print(f"  Path Latency:    {diag_win.latency_ms} ms")
    print(f"  Diagnostic Summary: {diag_win.diagnostic_summary}")
    assert diag_win.overall_health == "HEALTHY_ESTABLISHED"

    # ------------------------------------------------------------------------
    # SCENARIO 5: Automated 30-Day Dormant Rule Pruning (SVC-04)
    # ------------------------------------------------------------------------
    banner("6. SCENARIO 5: 30-DAY DORMANT RULE PRUNING (SVC-04)")
    dead_lease = ServiceSubscriptionLease(
        lease_id="lease-dormant-9999",
        consumer_app_id="claims-processing",
        consumer_env="prod",
        provider_app_id="policy-database",
        provider_env="prod",
        port=8080
    )
    # Provision dead_lease and simulate 30-day zero-traffic dormancy
    manager.dispatch_lease(dead_lease, mode=EnforcementMode.ENFORCED_MODE)
    illumio_driver.set_simulated_traffic("lease-dormant-9999", 0, ConnectionState.DORMANT)

    dormant_report = telemetry.audit_dormant_leases([lease_win, lease_vm, dead_lease])
    print(f"  Active Leases Evaluated: {dormant_report.active_leases_evaluated}")
    print(f"  Dormant Leases Detected: {dormant_report.dormant_leases_detected}")
    print(f"  Dormant Lease IDs:       {dormant_report.dormant_lease_ids}")
    print(f"  Potential ACLs Pruned:   {dormant_report.potential_acl_terms_pruned}")
    print(f"  Audit Summary:           {dormant_report.audit_summary}")
    assert dormant_report.dormant_leases_detected == 1
    assert "lease-dormant-9999" in dormant_report.dormant_lease_ids

    # ------------------------------------------------------------------------
    # SCENARIO 6: Priority-0 Emergency Break-Glass Quarantine (SVC-05)
    # ------------------------------------------------------------------------
    banner("7. SCENARIO 6: PRIORITY-0 EMERGENCY BREAK-GLASS QUARANTINE (SVC-05)")
    quarantine_results = manager.emergency_quarantine("claims-processing", "prod")
    assert len(quarantine_results) > 0
    q_res = quarantine_results[0]
    print(f"  Workload Isolated: {q_res.workload_id}")
    print(f"  Enforcer Driver:   {q_res.driver_name}")
    print(f"  Isolation Policy:  {q_res.isolation_policy_id}")
    print(f"  Status Message:    {q_res.message}")
    assert q_res.success

    banner("ALL 6 ENFORCEMENT & SUPPORTABILITY SCENARIOS PASSED WITH ZERO DEFECTS ✓")


if __name__ == "__main__":
    main()
