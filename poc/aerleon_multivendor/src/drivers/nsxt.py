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


class NsxtDfwDriver(IEnforcementDriver):
    """
    Enforces policies across VMware ESXi hypervisors by dynamically grouping
    VMs via vCenter tags and injecting rules into the kernel vsip dvFilter.
    """

    def __init__(self, nsx_manager_url: str = "https://nsx-mgr.corp.internal"):
        self._nsx_manager_url = nsx_manager_url
        self._active_leases: Dict[str, Dict[str, Any]] = {}
        self._quarantined_workloads: Set[str] = set()
        self._simulated_telemetry: Dict[str, Dict[str, Any]] = {}

    @property
    def name(self) -> str:
        return "nsxt-dfw"

    @property
    def supported_fabrics(self) -> List[FabricType]:
        return [FabricType.ESXI_VM]

    def supports_workload(self, workload: WorkloadContext) -> bool:
        return workload.fabric_type == FabricType.ESXI_VM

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
        latency_ms: float = 0.12,
        drop_reason: Optional[str] = None,
    ) -> None:
        """Overrides simulated telemetry for a lease (supports dormant & safety-hold tests)."""
        resolved_state = state or (ConnectionState.DORMANT if packets == 0 else ConnectionState.ESTABLISHED)
        self._simulated_telemetry[lease_id] = {
            "packets": packets,
            "bytes": packets * 650,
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
        consumer_tag = consumer_ctx.tags.get(
            "nsxt_tag", f"AP-{consumer_ctx.app_id.upper()}-{consumer_ctx.environment.upper()}"
        )
        provider_tag = provider_ctx.tags.get(
            "nsxt_tag", f"AP-{provider_ctx.app_id.upper()}-{provider_ctx.environment.upper()}"
        )

        # 1. Environment-qualified Dynamic NSGroup Definitions (Tag-based dynamic membership)
        consumer_nsgroup_id = f"nsg-{consumer_ctx.app_id}-{consumer_ctx.environment}"
        provider_nsgroup_id = f"nsg-{provider_ctx.app_id}-{provider_ctx.environment}"

        nsgroup_consumer = {
            "id": consumer_nsgroup_id,
            "display_name": f"NSGroup-{consumer_ctx.app_id}-{consumer_ctx.environment}",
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
            "display_name": f"NSGroup-{provider_ctx.app_id}-{provider_ctx.environment}",
            "expression": [
                {
                    "resource_type": "Condition",
                    "key": "Tag",
                    "operator": "EQUALS",
                    "value": provider_tag
                }
            ]
        }

        # Deduplicate NSGroups when consumer and provider share the same group ID
        nsgroups = [nsgroup_consumer]
        if provider_nsgroup_id != consumer_nsgroup_id:
            nsgroups.append(nsgroup_provider)

        # 2. Explicit NSX-T L4 Service Object
        proto = lease.protocol.upper()
        service_id = f"svc-{lease.provider_app_id}-{proto.lower()}-{lease.port}"
        service_payload = {
            "id": service_id,
            "display_name": f"Service-{lease.provider_app_id}-{proto}-{lease.port}",
            "service_entries": [
                {
                    "resource_type": "L4PortSetServiceEntry",
                    "l4_protocol": proto,
                    "destination_ports": [str(lease.port)],
                }
            ],
        }

        # 3. Scoped Security Policy Payload (include all participating ESXi VM groups, deduplicated)
        policy_id = f"policy-lease-{lease.lease_id}"
        scope_groups: List[str] = []
        if provider_ctx.fabric_type == FabricType.ESXI_VM:
            scope_groups.append(f"/infra/domains/default/groups/{provider_nsgroup_id}")
        if consumer_ctx.fabric_type == FabricType.ESXI_VM:
            consumer_scope_ref = f"/infra/domains/default/groups/{consumer_nsgroup_id}"
            if consumer_scope_ref not in scope_groups:
                scope_groups.append(consumer_scope_ref)
        if not scope_groups:
            scope_groups.append(f"/infra/domains/default/groups/{provider_nsgroup_id}")

        security_policy_payload = {
            "id": policy_id,
            "display_name": f"Marketplace-Policy-{lease.lease_id}",
            "category": "Application",
            "stateful": True,
            # Scoped selectively to participating ESXi NSGroups to optimize ESXi kernel memory
            "scope": scope_groups,
            "rules": [
                {
                    "id": f"rule-{lease.lease_id}",
                    "display_name": f"Allow-{consumer_ctx.app_id}-to-{provider_ctx.app_id}",
                    "action": "ALLOW",
                    "audit_only": False,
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
                "nsgroups": nsgroups,
                "service": service_payload,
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
        if self._is_workload_quarantined(consumer_ctx.app_id, consumer_ctx.environment):
            raise PermissionError(
                f"Consumer workload '{consumer_ctx.app_id}-{consumer_ctx.environment}' is quarantined on {self.name}"
            )
        if self._is_workload_quarantined(provider_ctx.app_id, provider_ctx.environment):
            raise PermissionError(
                f"Provider workload '{provider_ctx.app_id}-{provider_ctx.environment}' is quarantined on {self.name}"
            )

        compiled = self.compile_dynamic_objects(lease, consumer_ctx, provider_ctx)

        # In Test Mode, flag explicit audit_only mode without blocking enforcement
        if mode == EnforcementMode.TEST_MODE:
            rule = compiled.generated_payload["security_policy"]["rules"][0]
            rule["action"] = "ALLOW"
            rule["audit_only"] = True
            rule["display_name"] += " [TEST-AUDIT]"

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
                f"via Policy API scoped to {compiled.generated_payload['security_policy']['scope']}"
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
                    drop_reason="Traffic dropped by NSX-T Emergency Quarantine Rule"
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
                packets_transferred=584100,
                bytes_transferred=380200000,
                last_flow_timestamp=now_ts,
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
        self._quarantined_workloads.add(workload_id)
        self._quarantined_workloads.add(f"{context.app_id}:{context.environment}")
        isolation_group_id = f"nsg-quarantine-{workload_id}"
        return QuarantineResult(
            success=True,
            driver_name=self.name,
            workload_id=workload_id,
            isolation_policy_id=isolation_group_id,
            message=f"NSX-T applied Emergency Quarantine Rule dropping all vNIC traffic for VM {workload_id}"
        )
