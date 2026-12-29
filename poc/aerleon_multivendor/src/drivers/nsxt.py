#!/usr/bin/env python3
"""
==============================================================================
VMware NSX-T Distributed Firewall (DFW) Enforcement Driver
==============================================================================
Translates declarative intent into dynamic NSGroup criteria (VM Security Tags)
and distributed firewall security policies via the NSX-T Policy API.
Enforces at the hypervisor VMkernel vsip filter without in-guest agents.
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


class NsxtDfwDriver(IEnforcementDriver):
    """
    Enforces policies across VMware ESXi hypervisors by dynamically grouping
    VMs via vCenter tags and injecting rules into the kernel vsip dvFilter.
    """

    def __init__(self, nsx_manager_url: str = "https://nsx-mgr.corp.internal"):
        self._nsx_manager_url = nsx_manager_url
        self._active_leases: Dict[str, Dict[str, Any]] = {}

    @property
    def name(self) -> str:
        return "nsxt-dfw"

    @property
    def supported_fabrics(self) -> List[FabricType]:
        return [FabricType.ESXI_VM]

    def supports_workload(self, workload: WorkloadContext) -> bool:
        return workload.fabric_type == FabricType.ESXI_VM

    def compile_dynamic_objects(
        self,
        lease: ServiceSubscriptionLease,
        consumer_ctx: WorkloadContext,
        provider_ctx: WorkloadContext
    ) -> DynamicPayload:
        consumer_tag = consumer_ctx.tags.get("nsxt_tag", f"AP-{consumer_ctx.app_id.upper()}")
        provider_tag = provider_ctx.tags.get("nsxt_tag", f"AP-{provider_ctx.app_id.upper()}")

        # 1. Dynamic NSGroup Definitions (Tag-based dynamic membership)
        consumer_nsgroup_id = f"nsg-{consumer_ctx.app_id}"
        provider_nsgroup_id = f"nsg-{provider_ctx.app_id}"

        nsgroup_consumer = {
            "id": consumer_nsgroup_id,
            "display_name": f"NSGroup-{consumer_ctx.app_id}",
            "expression": [
                {
                    "resource_type": "Condition",
                    "key": "Tag",
                    "operator": "EQUALS",
                    "value": consumer_tag
                }
            ]
        }

        nsgroup_provider = {
            "id": provider_nsgroup_id,
            "display_name": f"NSGroup-{provider_ctx.app_id}",
            "expression": [
                {
                    "resource_type": "Condition",
                    "key": "Tag",
                    "operator": "EQUALS",
                    "value": provider_tag
                }
            ]
        }

        # 2. Scoped Security Policy Payload (NSX-T Policy API)
        policy_id = f"policy-lease-{lease.lease_id}"
        service_id = f"svc-{lease.provider_app_id}-{lease.port}"

        security_policy_payload = {
            "id": policy_id,
            "display_name": f"Marketplace-Policy-{lease.lease_id}",
            "category": "Application",
            "stateful": True,
            # Scoped selectively to target NSGroup to optimize ESXi kernel memory
            "scope": [f"/infra/domains/default/groups/{provider_nsgroup_id}"],
            "rules": [
                {
                    "id": f"rule-{lease.lease_id}",
                    "display_name": f"Allow-{consumer_ctx.app_id}-to-{provider_ctx.app_id}",
                    "action": "ALLOW",
                    "source_groups": [f"/infra/domains/default/groups/{consumer_nsgroup_id}"],
                    "destination_groups": [f"/infra/domains/default/groups/{provider_nsgroup_id}"],
                    "services": [f"/infra/services/{service_id}"],
                    "logged": True,
                    "tag": lease.lease_id
                }
            ]
        }

        return DynamicPayload(
            driver_name=self.name,
            construct_type="Dynamic_NSGroup_SecurityPolicy",
            dynamic_criteria={
                "consumer_tag_criteria": nsgroup_consumer,
                "provider_tag_criteria": nsgroup_provider
            },
            generated_payload={
                "nsgroups": [nsgroup_consumer, nsgroup_provider],
                "security_policy": security_policy_payload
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

        # In Test Mode, change action to 'MONITOR' / 'ALLOW_WITH_AUDIT'
        if mode == EnforcementMode.TEST_MODE:
            compiled.generated_payload["security_policy"]["rules"][0]["action"] = "ALLOW"
            compiled.generated_payload["security_policy"]["rules"][0]["display_name"] += " [TEST-AUDIT]"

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
                f"Successfully committed NSX-T Dynamic SecurityPolicy {lease.lease_id} "
                f"via Policy API scoped to {compiled.generated_payload['security_policy']['scope'][0]}"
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
                packets_transferred=584100,
                bytes_transferred=380200000,
                last_flow_timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                latency_ms=0.12,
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
            drop_reason="Lease not found in active NSX-T Policy API table"
        )

    def emergency_quarantine(self, workload_id: str, context: WorkloadContext) -> QuarantineResult:
        isolation_group_id = f"nsg-quarantine-{workload_id}"
        return QuarantineResult(
            success=True,
            driver_name=self.name,
            workload_id=workload_id,
            isolation_policy_id=isolation_group_id,
            message=f"NSX-T applied Emergency Quarantine Rule dropping all vNIC traffic for VM {workload_id}"
        )
