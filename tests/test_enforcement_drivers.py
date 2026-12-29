"""
Day-2 State-Transition & Enforcement Driver Lifecycle Tests

Verifies EnforcementManager, IllumioDriver (illumio-core), NsxtDfwDriver (nsxt-dfw),
AerleonPerimeterDriver (aerleon-perimeter), NautobotSSoTResolver, and TelemetryEngine
across all Day-2 lifecycle transitions:
  - Dispatch in TEST_MODE and ENFORCED_MODE
  - Dynamic fabric-based driver auto-selection & cross-boundary dual dispatch
  - Idempotent telemetry polling (Refresh #1 == Refresh #2)
  - Closed-loop diagnostics (HEALTHY_ESTABLISHED, DORMANT_ZERO_TRAFFIC, CRITICAL_DROP, UNKNOWN)
  - 30-day dormant zombie lease audit
  - Lease revocation & idempotent double-revoke
  - Priority-0 emergency break-glass quarantine
  - Fail-closed ValueError for unknown SSoT workloads
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import List

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
POC_SRC = REPO_ROOT / "poc" / "aerleon_multivendor" / "src"

if str(POC_SRC) not in sys.path:
    sys.path.insert(0, str(POC_SRC))

from drivers.aerleon import AerleonPerimeterDriver  # noqa: E402
from drivers.base import (  # noqa: E402
    ConnectionState,
    DynamicPayload,
    EnforcementMode,
    FabricType,
    FlowTelemetryResult,
    IEnforcementDriver,
    ProvisionResult,
    QuarantineResult,
    ServiceSubscriptionLease,
    WorkloadContext,
)
from drivers.illumio import IllumioDriver  # noqa: E402
from drivers.manager import EnforcementManager  # noqa: E402
from drivers.nsxt import NsxtDfwDriver  # noqa: E402
from drivers.ssot_resolver import NautobotSSoTResolver  # noqa: E402
from drivers.telemetry import TelemetryEngine  # noqa: E402


@pytest.fixture
def manager() -> EnforcementManager:
    mgr = EnforcementManager(ssot_resolver=NautobotSSoTResolver())
    mgr.register_driver(IllumioDriver())
    mgr.register_driver(NsxtDfwDriver())
    mgr.register_driver(AerleonPerimeterDriver(target_platform="checkpoint"))
    return mgr


# ---------------------------------------------------------------------------
# 1. Dispatch in TEST_MODE and ENFORCED_MODE + Fabric Auto-Selection
# ---------------------------------------------------------------------------
def test_illumio_dispatch_test_and_enforced_modes(manager: EnforcementManager) -> None:
    lease_test = ServiceSubscriptionLease(
        lease_id="lease-bm-test",
        consumer_app_id="claims-processing",
        consumer_env="prod",
        provider_app_id="policy-database",
        provider_env="prod",
        port=1433,
        protocol="TCP",
        compliance_tier="DORA-Critical",
    )
    res_test = manager.dispatch_lease(lease_test, mode=EnforcementMode.TEST_MODE)
    assert len(res_test) == 1
    assert res_test[0].driver_name == "illumio-core"
    assert res_test[0].success is True
    assert res_test[0].mode == EnforcementMode.TEST_MODE
    assert res_test[0].payload["provision"]["enforcement_mode"] == "test-mode"

    lease_enf = ServiceSubscriptionLease(
        lease_id="lease-bm-enf",
        consumer_app_id="claims-processing",
        consumer_env="prod",
        provider_app_id="policy-database",
        provider_env="prod",
        port=1433,
        protocol="TCP",
    )
    res_enf = manager.dispatch_lease(lease_enf, mode=EnforcementMode.ENFORCED_MODE)
    assert len(res_enf) == 1
    assert res_enf[0].driver_name == "illumio-core"
    assert res_enf[0].payload["provision"]["enforcement_mode"] == "enforced-mode"
    ruleset = res_enf[0].payload["ruleset"]["rules"][0]
    assert {"label": {"key": "app", "value": "claims-processing"}} in ruleset["consumers"]
    assert {"label": {"key": "app", "value": "policy-database"}} in ruleset["providers"]


def test_nsxt_dispatch_test_and_enforced_modes(manager: EnforcementManager) -> None:
    lease_test = ServiceSubscriptionLease(
        lease_id="lease-vm-test",
        consumer_app_id="crm-frontend",
        consumer_env="prod",
        provider_app_id="crm-frontend",
        provider_env="prod",
        port=8443,
        protocol="TCP",
    )
    res_test = manager.dispatch_lease(lease_test, mode=EnforcementMode.TEST_MODE)
    assert len(res_test) == 1
    assert res_test[0].driver_name == "nsxt-dfw"
    assert "[TEST-AUDIT]" in res_test[0].payload["security_policy"]["rules"][0]["display_name"]

    lease_enf = ServiceSubscriptionLease(
        lease_id="lease-vm-enf",
        consumer_app_id="crm-frontend",
        consumer_env="prod",
        provider_app_id="crm-frontend",
        provider_env="prod",
        port=8443,
        protocol="TCP",
    )
    res_enf = manager.dispatch_lease(lease_enf, mode=EnforcementMode.ENFORCED_MODE)
    assert len(res_enf) == 1
    assert res_enf[0].driver_name == "nsxt-dfw"
    assert "[TEST-AUDIT]" not in res_enf[0].payload["security_policy"]["rules"][0]["display_name"]
    assert res_enf[0].payload["security_policy"]["scope"] == ["/infra/domains/default/groups/nsg-crm-frontend"]


def test_cross_boundary_dual_dispatch_and_fallback(manager: EnforcementManager) -> None:
    # DMZ perimeter -> Bare-metal prod must engage BOTH illumio-core AND aerleon-perimeter
    lease_cross = ServiceSubscriptionLease(
        lease_id="lease-cross-01",
        consumer_app_id="partner-gateway",
        consumer_env="ext",
        provider_app_id="claims-processing",
        provider_env="prod",
        port=443,
        protocol="TCP",
        compliance_tier="PCI-DSS",
    )
    res_cross = manager.dispatch_lease(lease_cross, mode=EnforcementMode.ENFORCED_MODE)
    driver_names = [r.driver_name for r in res_cross]
    assert driver_names == ["illumio-core", "aerleon-perimeter"]
    assert "term allow-partner-gateway-to-claims-processing" in res_cross[1].payload["policy_term"]

    # K8s pod (no dedicated Cilium driver registered) falls back cleanly to aerleon-perimeter
    lease_k8s = ServiceSubscriptionLease(
        lease_id="lease-k8s-fallback",
        consumer_app_id="payment-api",
        consumer_env="prod",
        provider_app_id="payment-api",
        provider_env="prod",
        port=8443,
        protocol="TCP",
    )
    res_k8s = manager.dispatch_lease(lease_k8s, mode=EnforcementMode.TEST_MODE)
    assert [r.driver_name for r in res_k8s] == ["aerleon-perimeter"]


# ---------------------------------------------------------------------------
# 2. Idempotent Telemetry Polling (Refresh #1 -> Refresh #2) & Diagnostics
# ---------------------------------------------------------------------------
def test_telemetry_query_is_idempotent_across_refreshes(manager: EnforcementManager) -> None:
    lease = ServiceSubscriptionLease(
        lease_id="lease-idem-01",
        consumer_app_id="claims-processing",
        consumer_env="prod",
        provider_app_id="policy-database",
        provider_env="prod",
        port=1433,
    )
    manager.dispatch_lease(lease, mode=EnforcementMode.ENFORCED_MODE)
    telemetry = TelemetryEngine(manager)

    refresh_1 = telemetry.diagnose_connection("lease-idem-01")
    refresh_2 = telemetry.diagnose_connection("lease-idem-01")

    assert refresh_1.overall_health == "HEALTHY_ESTABLISHED"
    assert refresh_2.overall_health == refresh_1.overall_health
    assert refresh_2.total_packets == refresh_1.total_packets == 142900
    assert refresh_2.latency_ms == refresh_1.latency_ms == 0.45
    assert len(refresh_1.enforcer_breakdowns) == len(refresh_2.enforcer_breakdowns) == 1


def test_telemetry_critical_drop_and_unknown_states() -> None:
    class DroppingDriver(IEnforcementDriver):
        @property
        def name(self) -> str:
            return "dropping-stub"

        @property
        def supported_fabrics(self) -> List[FabricType]:
            return [FabricType.BARE_METAL]

        def supports_workload(self, workload: WorkloadContext) -> bool:
            return workload.fabric_type == FabricType.BARE_METAL

        def compile_dynamic_objects(self, lease, consumer_ctx, provider_ctx) -> DynamicPayload:
            return DynamicPayload(self.name, "stub", {}, {})

        def provision_lease(self, lease, consumer_ctx, provider_ctx, mode=EnforcementMode.ENFORCED_MODE) -> ProvisionResult:
            return ProvisionResult(True, self.name, mode, "stub", {}, "ok")

        def revoke_lease(self, lease_id: str) -> bool:
            return True

        def query_telemetry(self, lease_id: str, time_window_hours: int = 24) -> FlowTelemetryResult:
            return FlowTelemetryResult(
                lease_id=lease_id,
                driver_name=self.name,
                state=ConnectionState.DROPPED,
                packets_transferred=0,
                bytes_transferred=0,
                last_flow_timestamp="2026-01-01T00:00:00Z",
                latency_ms=0.0,
                drop_reason="DENY_GUARDRAIL",
            )

        def emergency_quarantine(self, workload_id: str, context: WorkloadContext) -> QuarantineResult:
            return QuarantineResult(True, self.name, workload_id, "q-1", "isolated")

    # Empty manager -> UNKNOWN
    empty_mgr = EnforcementManager(ssot_resolver=NautobotSSoTResolver())
    assert TelemetryEngine(empty_mgr).diagnose_connection("lease-missing").overall_health == "UNKNOWN"

    # Dropping driver -> CRITICAL_DROP
    drop_mgr = EnforcementManager(ssot_resolver=NautobotSSoTResolver())
    drop_mgr.register_driver(DroppingDriver())
    lease = ServiceSubscriptionLease("lease-drop", "claims-processing", "prod", "policy-database", "prod", 443)
    drop_mgr.dispatch_lease(lease)
    diag = TelemetryEngine(drop_mgr).diagnose_connection("lease-drop")
    assert diag.overall_health == "CRITICAL_DROP"


# ---------------------------------------------------------------------------
# 3. Dormant Zombie Lease Audit & Lease Revocation State Transitions
# ---------------------------------------------------------------------------
def test_dormant_zombie_lease_audit_and_revoke_lifecycle(manager: EnforcementManager) -> None:
    active_lease = ServiceSubscriptionLease(
        lease_id="lease-active-1",
        consumer_app_id="claims-processing",
        consumer_env="prod",
        provider_app_id="policy-database",
        provider_env="prod",
        port=1433,
    )
    vm_lease = ServiceSubscriptionLease(
        lease_id="lease-active-2",
        consumer_app_id="crm-frontend",
        consumer_env="prod",
        provider_app_id="crm-frontend",
        provider_env="prod",
        port=8443,
    )
    zombie_lease = ServiceSubscriptionLease(
        lease_id="lease-zombie-99",
        consumer_app_id="claims-processing",
        consumer_env="prod",
        provider_app_id="policy-database",
        provider_env="prod",
        port=8080,
    )

    manager.dispatch_lease(active_lease)
    manager.dispatch_lease(vm_lease)
    telemetry = TelemetryEngine(manager)

    # Audit before revoke: only zombie_lease is dormant
    audit_before = telemetry.audit_dormant_leases([active_lease, vm_lease, zombie_lease], inactivity_days=30)
    assert audit_before.active_leases_evaluated == 3
    assert audit_before.dormant_leases_detected == 1
    assert audit_before.dormant_lease_ids == ["lease-zombie-99"]
    assert audit_before.potential_acl_terms_pruned == 2

    # Revoke active_lease -> transitions from ESTABLISHED to DORMANT
    revoke_status = manager.revoke_lease("lease-active-1")
    assert revoke_status == {"illumio-core": True}

    # Repeat revoke is safe/idempotent (returns False across drivers)
    repeat_revoke = manager.revoke_lease("lease-active-1")
    assert all(val is False for val in repeat_revoke.values())

    diag_after = telemetry.diagnose_connection("lease-active-1")
    assert diag_after.overall_health == "DORMANT_ZERO_TRAFFIC"
    assert diag_after.total_packets == 0

    audit_after = telemetry.audit_dormant_leases([active_lease, vm_lease, zombie_lease])
    assert audit_after.dormant_leases_detected == 2
    assert set(audit_after.dormant_lease_ids) == {"lease-active-1", "lease-zombie-99"}


# ---------------------------------------------------------------------------
# 4. Priority-0 Emergency Break-Glass Quarantine & Unknown Workload ValueError
# ---------------------------------------------------------------------------
def test_emergency_quarantine_across_all_supported_fabrics(manager: EnforcementManager) -> None:
    q_bm = manager.emergency_quarantine("claims-processing", "prod")
    assert len(q_bm) == 1
    assert q_bm[0].success is True
    assert q_bm[0].driver_name == "illumio-core"
    assert q_bm[0].isolation_policy_id == "quarantine-pce-claims-processing-prod"

    q_vm = manager.emergency_quarantine("crm-frontend", "prod")
    assert len(q_vm) == 1
    assert q_vm[0].success is True
    assert q_vm[0].driver_name == "nsxt-dfw"
    assert q_vm[0].isolation_policy_id == "nsg-quarantine-crm-frontend-prod"

    q_gw = manager.emergency_quarantine("partner-gateway", "ext")
    assert len(q_gw) == 1
    assert q_gw[0].success is True
    assert q_gw[0].driver_name == "aerleon-perimeter"
    assert q_gw[0].isolation_policy_id == "drop-all-partner-gateway-ext"


def test_unknown_workload_raises_value_error(manager: EnforcementManager) -> None:
    bad_lease = ServiceSubscriptionLease(
        lease_id="lease-unknown",
        consumer_app_id="nonexistent-app",
        consumer_env="prod",
        provider_app_id="policy-database",
        provider_env="prod",
        port=1433,
    )
    with pytest.raises(ValueError, match="Failed to resolve workloads from Nautobot SSoT"):
        manager.dispatch_lease(bad_lease)

    with pytest.raises(ValueError, match="not found in Nautobot SSoT"):
        manager.emergency_quarantine("ghost-workload", "prod")
