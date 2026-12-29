#!/usr/bin/env python3
"""
==============================================================================
Aerleon Perimeter & Cloud Gateway Enforcement Driver
==============================================================================
Wraps Aerleon multi-vendor compilation targets (Check Point, Cisco, Palo Alto,
AWS Security Groups) for edge border gateways and transit routing boundaries.
==============================================================================
"""

from typing import List, Dict, Any, Optional, Set
from datetime import datetime, timezone
from .base import (
    IEnforcementDriver,
    FabricType,
    EnforcementMode,
    ConnectionState,
    WorkloadContext,
    ServiceSubscriptionLease,
    DynamicPayload,
    ProvisionResult,
    FlowTelemetryResult,
    QuarantineResult,
)


class AerleonPerimeterDriver(IEnforcementDriver):
    """
    Enforces policies across physical and cloud perimeter gateways using Aerleon
    compilation into Check Point objects, Cisco ACLs, and AWS Security Groups.
    """

    def __init__(self, target_platform: str = "checkpoint"):
        self._target_platform = target_platform
        self._active_leases: Dict[str, Dict[str, Any]] = {}
        self._quarantined_workloads: Set[str] = set()
        self._simulated_telemetry: Dict[str, Dict[str, Any]] = {}

    @property
    def name(self) -> str:
        return "aerleon-perimeter"

    @property
    def supported_fabrics(self) -> List[FabricType]:
        return [FabricType.PERIMETER_GATEWAY, FabricType.CLOUD_VPC]

    def supports_workload(self, workload: WorkloadContext) -> bool:
        return workload.fabric_type in self.supported_fabrics

    def _is_workload_quarantined(self, app_id: str, environment: str) -> bool:
        return (
            f"{app_id}-{environment}" in self._quarantined_workloads
            or f"{app_id}:{environment}" in self._quarantined_workloads
        )

    def set_simulated_traffic(
        self,
        lease_id: str,
        packets: int,
        state: Optional[ConnectionState] = None,
        *,
        latency_ms: float = 1.85,
        drop_reason: Optional[str] = None,
    ) -> None:
        """Overrides simulated telemetry for a lease (supports dormant & safety-hold tests)."""
        resolved_state = state or (ConnectionState.DORMANT if packets == 0 else ConnectionState.ESTABLISHED)
        self._simulated_telemetry[lease_id] = {
            "packets": packets,
            "bytes": packets * 510,
            "state": resolved_state,
            "latency_ms": 0.0 if resolved_state in (ConnectionState.DORMANT, ConnectionState.DROPPED, ConnectionState.UNREACHABLE) else latency_ms,
            "drop_reason": drop_reason,
        }

    def compile_dynamic_objects(
        self,
        lease: ServiceSubscriptionLease,
        consumer_ctx: WorkloadContext,
        provider_ctx: WorkloadContext
    ) -> DynamicPayload:
        # Fail closed if either endpoint lacks an authoritative IP address
        if not consumer_ctx.ip_address or not consumer_ctx.ip_address.strip():
            raise ValueError(
                f"AerleonPerimeterDriver requires a valid ip_address for consumer workload "
                f"'{consumer_ctx.app_id}:{consumer_ctx.environment}'"
            )
        if not provider_ctx.ip_address or not provider_ctx.ip_address.strip():
            raise ValueError(
                f"AerleonPerimeterDriver requires a valid ip_address for provider workload "
                f"'{provider_ctx.app_id}:{provider_ctx.environment}'"
            )

        consumer_ip = consumer_ctx.ip_address.strip()
        provider_ip = provider_ctx.ip_address.strip()

        consumer_net = f"NET_{consumer_ctx.app_id.upper()}_{consumer_ctx.environment.upper()}"
        provider_net = f"NET_{provider_ctx.app_id.upper()}_{provider_ctx.environment.upper()}"

        aerleon_network_def = {
            consumer_net: consumer_ip,
            provider_net: provider_ip,
        }

        aerleon_term_pol = (
            f"term allow-{consumer_ctx.app_id}-to-{provider_ctx.app_id} {{\n"
            f"  comment:: \"Automated Marketplace Lease {lease.lease_id}\"\n"
            f"  source-address:: {consumer_net}\n"
            f"  destination-address:: {provider_net}\n"
            f"  protocol:: {lease.protocol.lower()}\n"
            f"  destination-port:: {lease.port}\n"
            f"  action:: accept\n"
            f"}}"
        )

        target_device = (
            consumer_ctx.tags.get("device")
            or provider_ctx.tags.get("device")
            or "perimeter-fw-01"
        )

        return DynamicPayload(
            driver_name=self.name,
            construct_type="Aerleon_MultiVendor_Policy",
            dynamic_criteria={
                "target_platform": self._target_platform,
                "network_definitions": aerleon_network_def
            },
            generated_payload={
                "policy_term": aerleon_term_pol,
                "target_device": target_device,
                "compiled_format": self._target_platform,
                "audit_only": False,
            }
        )

    def provision_lease(
        self,
        lease: ServiceSubscriptionLease,
        consumer_ctx: WorkloadContext,
        provider_ctx: WorkloadContext,
        mode: EnforcementMode = EnforcementMode.ENFORCED_MODE
    ) -> ProvisionResult:
        if self._is_workload_quarantined(consumer_ctx.app_id, consumer_ctx.environment):
            raise PermissionError(
                f"Consumer workload '{consumer_ctx.app_id}-{consumer_ctx.environment}' is quarantined on {self.name}"
            )
        if self._is_workload_quarantined(provider_ctx.app_id, provider_ctx.environment):
            raise PermissionError(
                f"Provider workload '{provider_ctx.app_id}-{provider_ctx.environment}' is quarantined on {self.name}"
            )

        compiled = self.compile_dynamic_objects(lease, consumer_ctx, provider_ctx)

        if mode == EnforcementMode.TEST_MODE:
            term = compiled.generated_payload["policy_term"]
            audit_lines = (
                "  comment:: \"TEST-MODE AUDIT ONLY (passive illumination)\"\n"
                "  logging:: true\n"
                "}"
            )
            compiled.generated_payload["policy_term"] = term[:-1] + audit_lines
            compiled.generated_payload["audit_only"] = True

        self._active_leases[lease.lease_id] = {
            "lease": lease,
            "compiled": compiled,
            "mode": mode,
            "provisioned_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        }

        return ProvisionResult(
            success=True,
            driver_name=self.name,
            mode=mode,
            target_construct=compiled.construct_type,
            payload=compiled.generated_payload,
            message=(
                f"Successfully compiled Aerleon perimeter ACL for {lease.lease_id} "
                f"targeting {compiled.generated_payload['target_device']} in {mode.value.upper()}"
            )
        )

    def revoke_lease(self, lease_id: str) -> bool:
        self._simulated_telemetry.pop(lease_id, None)
        if lease_id in self._active_leases:
            del self._active_leases[lease_id]
            return True
        return False

    def query_telemetry(self, lease_id: str, time_window_hours: int = 24) -> FlowTelemetryResult:
        now_ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        if lease_id in self._active_leases:
            lease: ServiceSubscriptionLease = self._active_leases[lease_id]["lease"]
            if (
                self._is_workload_quarantined(lease.consumer_app_id, lease.consumer_env)
                or self._is_workload_quarantined(lease.provider_app_id, lease.provider_env)
            ):
                return FlowTelemetryResult(
                    lease_id=lease_id,
                    driver_name=self.name,
                    state=ConnectionState.DROPPED,
                    packets_transferred=0,
                    bytes_transferred=0,
                    last_flow_timestamp=now_ts,
                    latency_ms=0.0,
                    drop_reason="Traffic dropped by Aerleon Perimeter drop-all quarantine ACL"
                )

            if lease_id in self._simulated_telemetry:
                sim = self._simulated_telemetry[lease_id]
                return FlowTelemetryResult(
                    lease_id=lease_id,
                    driver_name=self.name,
                    state=sim["state"],
                    packets_transferred=sim["packets"],
                    bytes_transferred=sim["bytes"],
                    last_flow_timestamp=now_ts if sim["packets"] > 0 else "NEVER",
                    latency_ms=sim["latency_ms"],
                    drop_reason=sim["drop_reason"]
                )

            return FlowTelemetryResult(
                lease_id=lease_id,
                driver_name=self.name,
                state=ConnectionState.ESTABLISHED,
                packets_transferred=88400,
                bytes_transferred=45100000,
                last_flow_timestamp=now_ts,
                latency_ms=1.85,
                drop_reason=None
            )
        return FlowTelemetryResult(
            lease_id=lease_id,
            driver_name=self.name,
            state=ConnectionState.DORMANT,
            packets_transferred=0,
            bytes_transferred=0,
            last_flow_timestamp="NEVER",
            latency_ms=0.0,
            drop_reason="Lease not found in active Aerleon rule table"
        )

    def emergency_quarantine(self, workload_id: str, context: WorkloadContext) -> QuarantineResult:
        self._quarantined_workloads.add(workload_id)
        self._quarantined_workloads.add(f"{context.app_id}:{context.environment}")
        return QuarantineResult(
            success=True,
            driver_name=self.name,
            workload_id=workload_id,
            isolation_policy_id=f"drop-all-{workload_id}",
            message=f"Aerleon generated immediate drop-all ACL term for perimeter gateway isolating {workload_id}"
        )
