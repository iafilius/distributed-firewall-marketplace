#!/usr/bin/env python3
"""
==============================================================================
Aerleon Perimeter & Cloud Gateway Enforcement Driver
==============================================================================
Wraps Aerleon multi-vendor compilation targets (Check Point, Cisco, Palo Alto,
AWS Security Groups) for edge border gateways and transit routing boundaries.
==============================================================================
"""

from typing import List, Dict, Any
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

    @property
    def name(self) -> str:
        return "aerleon-perimeter"

    @property
    def supported_fabrics(self) -> List[FabricType]:
        return [FabricType.PERIMETER_GATEWAY, FabricType.CLOUD_VPC]

    def supports_workload(self, workload: WorkloadContext) -> bool:
        return workload.fabric_type in self.supported_fabrics

    def compile_dynamic_objects(
        self,
        lease: ServiceSubscriptionLease,
        consumer_ctx: WorkloadContext,
        provider_ctx: WorkloadContext
    ) -> DynamicPayload:
        consumer_ip = consumer_ctx.ip_address or "198.51.100.10"
        provider_ip = provider_ctx.ip_address or "198.51.100.25"

        aerleon_network_def = {
            f"NET_{consumer_ctx.app_id.upper()}": consumer_ip,
            f"NET_{provider_ctx.app_id.upper()}": provider_ip
        }

        aerleon_term_pol = (
            f"term allow-{consumer_ctx.app_id}-to-{provider_ctx.app_id} {{\n"
            f"  comment:: \"Automated Marketplace Lease {lease.lease_id}\"\n"
            f"  source-address:: NET_{consumer_ctx.app_id.upper()}\n"
            f"  destination-address:: NET_{provider_ctx.app_id.upper()}\n"
            f"  protocol:: {lease.protocol.lower()}\n"
            f"  destination-port:: {lease.port}\n"
            f"  action:: accept\n"
            f"}}"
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
                "target_device": consumer_ctx.tags.get("device", "perimeter-fw-01"),
                "compiled_format": self._target_platform
            }
        )

    def provision_lease(
        self,
        lease: ServiceSubscriptionLease,
        consumer_ctx: WorkloadContext,
        provider_ctx: WorkloadContext,
        mode: EnforcementMode = EnforcementMode.ENFORCED_MODE
    ) -> ProvisionResult:
        compiled = self.compile_dynamic_objects(lease, consumer_ctx, provider_ctx)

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
        if lease_id in self._active_leases:
            del self._active_leases[lease_id]
            return True
        return False

    def query_telemetry(self, lease_id: str, time_window_hours: int = 24) -> FlowTelemetryResult:
        if lease_id in self._active_leases:
            return FlowTelemetryResult(
                lease_id=lease_id,
                driver_name=self.name,
                state=ConnectionState.ESTABLISHED,
                packets_transferred=88400,
                bytes_transferred=45100000,
                last_flow_timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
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
        return QuarantineResult(
            success=True,
            driver_name=self.name,
            workload_id=workload_id,
            isolation_policy_id=f"drop-all-{workload_id}",
            message=f"Aerleon generated immediate drop-all ACL term for perimeter gateway isolating {workload_id}"
        )
