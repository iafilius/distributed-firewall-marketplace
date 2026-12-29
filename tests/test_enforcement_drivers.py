"""
Day-2 State-Transition & Enforcement Driver Lifecycle Tests

Verifies EnforcementManager, IllumioDriver (illumio-core), NsxtDfwDriver (nsxt-dfw),
AerleonPerimeterDriver (aerleon-perimeter), NautobotSSoTResolver, and TelemetryEngine
across all Day-2 lifecycle transitions and hardened security invariants:
  - Dispatch in TEST_MODE and ENFORCED_MODE (including Aerleon logging/audit & NSX-T audit_only)
  - Dynamic fabric-based dual EW driver selection (consumer + provider + perimeter)
  - Atomic rollback on partial dispatch failure & stale-driver revocation on re-dispatch
  - SAFETY_HOLD_ACTIVE_TRAFFIC circuit breaker on revoke_lease (refuses live traffic, force=True overrides)
  - Unknown/revoked lease telemetry returning UNKNOWN and revoke returning {} (zero fan-out)
  - Serial inspection latency summation & bottleneck packet min across multi-hop paths
  - Diagnostics states: HEALTHY_ESTABLISHED, DORMANT_ZERO_TRAFFIC, CRITICAL_DROP,
    UNREACHABLE, PARTIAL_DEGRADED, UNKNOWN
  - 30-day dormant zombie lease audit (excluding DROPPED & UNREACHABLE leases)
  - Priority-0 emergency break-glass quarantine (stateful blocking, K8S_POD perimeter fallback,
    fail-closed RuntimeError when zero drivers can isolate)
  - Driver-specific invariants (Illumio cross-env unscoped_consumers & protocol validation,
    Aerleon missing-IP fail-closed, NSX-T env-qualified NSGroups/service payload, SSoT deepcopy)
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
    ActiveTrafficSafetyHoldError,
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
# 1. Dispatch in TEST_MODE and ENFORCED_MODE + Driver Payload Invariants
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
    assert res_enf[0].payload["service"]["name"] == "svc-policy-database-tcp-1433"
    ruleset = res_enf[0].payload["ruleset"]["rules"][0]
    assert ruleset["unscoped_consumers"] is False
    assert {"label": {"key": "app", "value": "claims-processing"}} in ruleset["consumers"]
    assert {"label": {"key": "app", "value": "policy-database"}} in ruleset["providers"]


def test_illumio_cross_env_unscoped_consumers_and_invalid_protocol() -> None:
    driver = IllumioDriver()
    consumer = WorkloadContext("partner-gateway", "ext", "gateway", FabricType.PERIMETER_GATEWAY, "198.51.100.25", location="dmz-border")
    provider = WorkloadContext("claims-processing", "prod", "worker", FabricType.BARE_METAL, "10.20.10.45", location="dc-ams01")

    lease_udp = ServiceSubscriptionLease("lease-udp", "partner-gateway", "ext", "claims-processing", "prod", 514, protocol="UDP")
    compiled = driver.compile_dynamic_objects(lease_udp, consumer, provider)
    assert compiled.generated_payload["provision"]["enforcement_mode"] == "enforced-mode"
    assert compiled.generated_payload["service"]["name"] == "svc-claims-processing-udp-514"
    rule = compiled.generated_payload["ruleset"]["rules"][0]
    assert rule["unscoped_consumers"] is True
    assert {"label": {"key": "env", "value": "ext"}} in rule["consumers"]
    assert {"label": {"key": "loc", "value": "dmz-border"}} in rule["consumers"]

    lease_icmp = ServiceSubscriptionLease("lease-icmp", "partner-gateway", "ext", "claims-processing", "prod", 0, protocol="ICMP")
    with pytest.raises(ValueError, match="only supports TCP or UDP"):
        driver.compile_dynamic_objects(lease_icmp, consumer, provider)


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
    test_rule = res_test[0].payload["security_policy"]["rules"][0]
    assert "[TEST-AUDIT]" in test_rule["display_name"]
    assert test_rule["audit_only"] is True
    # Deduplicated single NSGroup when consumer == provider
    assert len(res_test[0].payload["nsgroups"]) == 1
    assert res_test[0].payload["nsgroups"][0]["id"] == "nsg-crm-frontend-prod"
    # Explicit service object emitted
    assert res_test[0].payload["service"]["service_entries"][0]["l4_protocol"] == "TCP"
    assert res_test[0].payload["service"]["service_entries"][0]["destination_ports"] == ["8443"]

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
    enf_rule = res_enf[0].payload["security_policy"]["rules"][0]
    assert "[TEST-AUDIT]" not in enf_rule["display_name"]
    assert enf_rule["audit_only"] is False
    assert res_enf[0].payload["security_policy"]["scope"] == ["/infra/domains/default/groups/nsg-crm-frontend-prod"]


def test_cross_fabric_dual_ew_driver_selection_and_aerleon_invariants(manager: EnforcementManager) -> None:
    # 1. ESXi VM -> Bare-Metal engages BOTH EW drivers (illumio-core + nsxt-dfw) AND aerleon-perimeter
    lease_esxi_to_bm = ServiceSubscriptionLease(
        lease_id="lease-esxi-bm-01",
        consumer_app_id="crm-frontend",
        consumer_env="prod",
        provider_app_id="policy-database",
        provider_env="prod",
        port=1433,
        protocol="TCP",
    )
    res_multi = manager.dispatch_lease(lease_esxi_to_bm, mode=EnforcementMode.ENFORCED_MODE)
    driver_names = [r.driver_name for r in res_multi]
    assert driver_names == ["illumio-core", "nsxt-dfw", "aerleon-perimeter"]

    # NSX-T scope includes consumer ESXi VM NSGroup even when provider is bare-metal
    nsxt_res = next(r for r in res_multi if r.driver_name == "nsxt-dfw")
    assert "/infra/domains/default/groups/nsg-crm-frontend-prod" in nsxt_res.payload["security_policy"]["scope"]

    # Aerleon network keys include environment
    aerleon_res = next(r for r in res_multi if r.driver_name == "aerleon-perimeter")
    assert "NET_CRM-FRONTEND_PROD" in aerleon_res.payload["policy_term"]
    assert "NET_POLICY-DATABASE_PROD" in aerleon_res.payload["policy_term"]

    # 2. DMZ perimeter -> Bare-metal prod engages illumio-core + aerleon-perimeter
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
    assert [r.driver_name for r in res_cross] == ["illumio-core", "aerleon-perimeter"]
    assert "term allow-partner-gateway-to-claims-processing" in res_cross[1].payload["policy_term"]
    assert res_cross[1].payload["target_device"] == "checkpoint-cluster-01"

    # 3. K8s pod falls back cleanly to aerleon-perimeter AND respects TEST_MODE logging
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
    assert res_k8s[0].payload["audit_only"] is True
    assert "logging:: true" in res_k8s[0].payload["policy_term"]
    assert "TEST-MODE AUDIT ONLY" in res_k8s[0].payload["policy_term"]


def test_aerleon_missing_ip_fails_closed_and_reads_provider_device_tag() -> None:
    driver = AerleonPerimeterDriver()
    consumer = WorkloadContext("app-a", "prod", "web", FabricType.CLOUD_VPC, ip_address=None)
    provider = WorkloadContext("app-b", "ext", "gw", FabricType.PERIMETER_GATEWAY, ip_address="198.51.100.25", tags={"device": "palo-edge-02"})
    lease = ServiceSubscriptionLease("lease-noip", "app-a", "prod", "app-b", "ext", 443)

    with pytest.raises(ValueError, match="requires a valid ip_address"):
        driver.compile_dynamic_objects(lease, consumer, provider)

    consumer.ip_address = "10.50.1.10"
    compiled = driver.compile_dynamic_objects(lease, consumer, provider)
    assert compiled.generated_payload["target_device"] == "palo-edge-02"


def test_ssot_resolver_returns_deepcopy() -> None:
    ssot = NautobotSSoTResolver()
    ctx1 = ssot.resolve_workload("claims-processing", "prod")
    assert ctx1 is not None
    ctx1.ip_address = "203.0.113.99"
    ctx1.tags["tampered"] = "yes"

    ctx2 = ssot.resolve_workload("claims-processing", "prod")
    assert ctx2 is not None
    assert ctx2.ip_address == "10.20.10.45"
    assert "tampered" not in ctx2.tags


# ---------------------------------------------------------------------------
# 2. Dispatch Rollback on Failure & Stale-Driver Pruning on Re-Dispatch
# ---------------------------------------------------------------------------
def test_dispatch_rolls_back_on_partial_failure_and_prunes_stale_drivers() -> None:
    ssot = NautobotSSoTResolver()
    mgr = EnforcementManager(ssot_resolver=ssot)
    illumio = IllumioDriver()
    aerleon = AerleonPerimeterDriver()
    mgr.register_driver(illumio)
    mgr.register_driver(aerleon)

    # Register a bare-metal workload WITHOUT an IP so Illumio succeeds, Aerleon fails!
    ssot.register_workload(
        WorkloadContext("noip-gateway", "ext", "gateway", FabricType.PERIMETER_GATEWAY, ip_address=None, location="dmz")
    )
    failing_lease = ServiceSubscriptionLease("lease-rollback", "noip-gateway", "ext", "claims-processing", "prod", 443)

    with pytest.raises(ValueError, match="requires a valid ip_address"):
        mgr.dispatch_lease(failing_lease)

    # Illumio MUST have been rolled back cleanly and lease NOT indexed
    assert "lease-rollback" not in illumio._active_leases
    assert mgr.query_telemetry("lease-rollback") == []

    # Re-dispatch stale-driver pruning: first dispatch cross-boundary (illumio + aerleon),
    # then change workload location/fabric so only illumio is needed -> aerleon pruned!
    lease_re = ServiceSubscriptionLease("lease-redispatch", "partner-gateway", "ext", "claims-processing", "prod", 443)
    mgr.dispatch_lease(lease_re)
    assert "lease-redispatch" in illumio._active_leases
    assert "lease-redispatch" in aerleon._active_leases

    lease_re_same = ServiceSubscriptionLease("lease-redispatch", "claims-processing", "prod", "policy-database", "prod", 1433)
    mgr.dispatch_lease(lease_re_same)
    assert "lease-redispatch" in illumio._active_leases
    assert "lease-redispatch" not in aerleon._active_leases


# ---------------------------------------------------------------------------
# 3. SAFETY_HOLD_ACTIVE_TRAFFIC Circuit Breaker & Unknown Lease Handling
# ---------------------------------------------------------------------------
def test_safety_hold_active_traffic_blocks_revoke_until_zero_packets_or_force(manager: EnforcementManager) -> None:
    lease = ServiceSubscriptionLease(
        lease_id="lease-live-traffic",
        consumer_app_id="claims-processing",
        consumer_env="prod",
        provider_app_id="policy-database",
        provider_env="prod",
        port=1433,
    )
    manager.dispatch_lease(lease)
    illumio = manager.get_driver("illumio-core")
    assert isinstance(illumio, IllumioDriver)

    # 1. Default revoke_lease MUST halt with SAFETY_HOLD_ACTIVE_TRAFFIC when packets > 0
    with pytest.raises(ActiveTrafficSafetyHoldError) as exc_info:
        manager.revoke_lease("lease-live-traffic")
    assert exc_info.value.state == "SAFETY_HOLD_ACTIVE_TRAFFIC"
    assert exc_info.value.total_packets == 142900
    # Zero calls to driver.revoke_lease -> lease remains active
    assert "lease-live-traffic" in illumio._active_leases

    # 2. Setting traffic to 0 packets allows safe revocation without force=True
    illumio.set_simulated_traffic("lease-live-traffic", 0, ConnectionState.DORMANT)
    revoked = manager.revoke_lease("lease-live-traffic")
    assert revoked == {"illumio-core": True}
    assert "lease-live-traffic" not in illumio._active_leases

    # 3. Repeat revoke returns {} (no fan-out to unrelated drivers) and telemetry returns UNKNOWN
    assert manager.revoke_lease("lease-live-traffic") == {}
    assert manager.query_telemetry("lease-live-traffic") == []
    assert TelemetryEngine(manager).diagnose_connection("lease-live-traffic").overall_health == "UNKNOWN"

    # 4. Active traffic CAN be revoked with force=True
    lease_force = ServiceSubscriptionLease("lease-force-01", "claims-processing", "prod", "policy-database", "prod", 1433)
    manager.dispatch_lease(lease_force)
    assert manager.revoke_lease("lease-force-01", force=True) == {"illumio-core": True}


# ---------------------------------------------------------------------------
# 4. Telemetry Diagnostics: Serial Latency Sum, Bottleneck Min, States & Audit
# ---------------------------------------------------------------------------
def test_telemetry_query_idempotency_and_serial_hop_aggregation(manager: EnforcementManager) -> None:
    lease_cross = ServiceSubscriptionLease(
        lease_id="lease-serial-01",
        consumer_app_id="partner-gateway",
        consumer_env="ext",
        provider_app_id="claims-processing",
        provider_env="prod",
        port=443,
    )
    manager.dispatch_lease(lease_cross, mode=EnforcementMode.ENFORCED_MODE)
    telemetry = TelemetryEngine(manager)

    refresh_1 = telemetry.diagnose_connection("lease-serial-01")
    refresh_2 = telemetry.diagnose_connection("lease-serial-01")

    assert refresh_1.overall_health == "HEALTHY_ESTABLISHED"
    assert refresh_2.overall_health == refresh_1.overall_health
    # Bottleneck min across Illumio (142900) and Aerleon (88400) = 88400 (no double counting!)
    assert refresh_1.total_packets == refresh_2.total_packets == 88400
    # Cumulative serial inspection latency: 0.45 + 1.85 = 2.30 ms
    assert refresh_1.latency_ms == refresh_2.latency_ms == 2.3
    assert len(refresh_1.enforcer_breakdowns) == 2


def test_telemetry_unreachable_partial_degraded_and_dropped_excluded_from_dormant(
    manager: EnforcementManager,
) -> None:
    telemetry = TelemetryEngine(manager)
    illumio = manager.get_driver("illumio-core")
    aerleon = manager.get_driver("aerleon-perimeter")
    assert isinstance(illumio, IllumioDriver)
    assert isinstance(aerleon, AerleonPerimeterDriver)

    # Unknown lease returns UNKNOWN even when drivers are registered!
    assert telemetry.diagnose_connection("lease-never-provisioned").overall_health == "UNKNOWN"

    # Mixed hop states (ESTABLISHED on Illumio, DORMANT on Aerleon) -> PARTIAL_DEGRADED
    lease_mixed = ServiceSubscriptionLease("lease-mixed", "partner-gateway", "ext", "claims-processing", "prod", 443)
    manager.dispatch_lease(lease_mixed)
    aerleon.set_simulated_traffic("lease-mixed", 0, ConnectionState.DORMANT)
    diag_mixed = telemetry.diagnose_connection("lease-mixed")
    assert diag_mixed.overall_health == "PARTIAL_DEGRADED"

    # UNREACHABLE state takes precedence over ESTABLISHED/DORMANT
    lease_unreach = ServiceSubscriptionLease("lease-unreach", "claims-processing", "prod", "policy-database", "prod", 1433)
    manager.dispatch_lease(lease_unreach)
    illumio.set_simulated_traffic("lease-unreach", 0, ConnectionState.UNREACHABLE, drop_reason="Control plane timeout")
    assert telemetry.diagnose_connection("lease-unreach").overall_health == "UNREACHABLE"

    # DROPPED state takes precedence over everything
    lease_drop = ServiceSubscriptionLease("lease-drop", "claims-processing", "prod", "policy-database", "prod", 5432)
    manager.dispatch_lease(lease_drop)
    illumio.set_simulated_traffic("lease-drop", 0, ConnectionState.DROPPED, drop_reason="DENY_GUARDRAIL")
    assert telemetry.diagnose_connection("lease-drop").overall_health == "CRITICAL_DROP"

    # Genuine active-but-dormant zombie lease
    lease_dormant = ServiceSubscriptionLease("lease-dormant-real", "claims-processing", "prod", "policy-database", "prod", 8080)
    manager.dispatch_lease(lease_dormant)
    illumio.set_simulated_traffic("lease-dormant-real", 0, ConnectionState.DORMANT)
    assert telemetry.diagnose_connection("lease-dormant-real").overall_health == "DORMANT_ZERO_TRAFFIC"

    # audit_dormant_leases MUST exclude DROPPED and UNREACHABLE leases (never prune broken/quarantined rules!)
    audit = telemetry.audit_dormant_leases([lease_unreach, lease_drop, lease_dormant], inactivity_days=30)
    assert audit.active_leases_evaluated == 3
    assert audit.dormant_leases_detected == 1
    assert audit.dormant_lease_ids == ["lease-dormant-real"]


# ---------------------------------------------------------------------------
# 5. Priority-0 Emergency Break-Glass Quarantine (Stateful + K8s Fallback)
# ---------------------------------------------------------------------------
def test_emergency_quarantine_stateful_blocking_and_k8s_perimeter_fallback(
    manager: EnforcementManager,
) -> None:
    # Provision lease before quarantine
    lease_bm = ServiceSubscriptionLease("lease-pre-q", "claims-processing", "prod", "policy-database", "prod", 1433)
    manager.dispatch_lease(lease_bm)

    # Quarantine claims-processing -> telemetry immediately reflects DROPPED, and new leases refused
    q_bm = manager.emergency_quarantine("claims-processing", "prod")
    assert len(q_bm) == 1
    assert q_bm[0].driver_name == "illumio-core"
    assert q_bm[0].isolation_policy_id == "quarantine-pce-claims-processing-prod"

    diag_after_q = TelemetryEngine(manager).diagnose_connection("lease-pre-q")
    assert diag_after_q.overall_health == "CRITICAL_DROP"

    new_lease_blocked = ServiceSubscriptionLease("lease-post-q", "claims-processing", "prod", "policy-database", "prod", 443)
    with pytest.raises(PermissionError, match="quarantined"):
        manager.dispatch_lease(new_lease_blocked)

    # Quarantine ESXi VM & Perimeter GW
    q_vm = manager.emergency_quarantine("crm-frontend", "prod")
    assert [q.driver_name for q in q_vm] == ["nsxt-dfw"]
    assert q_vm[0].isolation_policy_id == "nsg-quarantine-crm-frontend-prod"

    q_gw = manager.emergency_quarantine("partner-gateway", "ext")
    assert [q.driver_name for q in q_gw] == ["aerleon-perimeter"]
    assert q_gw[0].isolation_policy_id == "drop-all-partner-gateway-ext"

    # K8S_POD (no dedicated Cilium driver) MUST fall back to aerleon-perimeter!
    q_k8s = manager.emergency_quarantine("payment-api", "prod")
    assert len(q_k8s) == 1
    assert q_k8s[0].driver_name == "aerleon-perimeter"
    assert q_k8s[0].isolation_policy_id == "drop-all-payment-api-prod"

    # Empty manager with zero capable drivers MUST raise RuntimeError (never silent [])
    empty_mgr = EnforcementManager(ssot_resolver=NautobotSSoTResolver())
    with pytest.raises(RuntimeError, match="no registered enforcement driver can isolate"):
        empty_mgr.emergency_quarantine("payment-api", "prod")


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
