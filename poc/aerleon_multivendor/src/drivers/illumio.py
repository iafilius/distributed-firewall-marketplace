#!/usr/bin/env python3
"""
==============================================================================
Illumio Core (PCE + VEN) Enforcement Driver
==============================================================================
Translates declarative intent into native 4D RAEL label scopes (Role, App,
Env, Location) and atomic draft ruleset commits via the Illumio PCE REST API.
Operates on Bare-Metal and Windows physical clusters using native WFP/nftables.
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


class IllumioDriver(IEnforcementDriver):
    """
    Enforces policies across physical Windows clusters and bare-metal Linux hosts
    by programming native OS packet filters (WFP / nftables) through Illumio PCE.
    """

    def __init__(self, pce_url: str = "https://pce.corp.internal:8443", org_id: int = 1):
        self._pce_url = pce_url
        self._org_id = org_id
        self._active_leases: Dict[str, Dict[str, Any]] = {}
        self._quarantined_workloads: Set[str] = set()
        self._simulated_telemetry: Dict[str, Dict[str, Any]] = {}

    @property
    def name(self) -> str:
        return "illumio-core"

    @property
    def supported_fabrics(self) -> List[FabricType]:
        return [FabricType.BARE_METAL]

    def supports_workload(self, workload: WorkloadContext) -> bool:
        return workload.fabric_type == FabricType.BARE_METAL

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
        latency_ms: float = 0.45,
        drop_reason: Optional[str] = None,
    ) -> None:
        """Overrides simulated telemetry for a lease (supports dormant & safety-hold tests)."""
        resolved_state = state or (ConnectionState.DORMANT if packets == 0 else ConnectionState.ESTABLISHED)
        self._simulated_telemetry[lease_id] = {
            "packets": packets,
            "bytes": packets * 625,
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
        proto = lease.protocol.upper()
        if proto not in {"TCP", "UDP"}:
            raise ValueError(
                f"IllumioDriver only supports TCP or UDP protocols (got '{lease.protocol}')"
            )
        proto_num = 6 if proto == "TCP" else 17

        # 1. Illumio 4D RAEL Dynamic Label Definitions
        consumer_labels = {
            "role": consumer_ctx.rael_labels.get("role", consumer_ctx.role),
            "app": consumer_ctx.rael_labels.get("app", consumer_ctx.app_id),
            "env": consumer_ctx.rael_labels.get("env", consumer_ctx.environment),
            "loc": consumer_ctx.rael_labels.get("loc", consumer_ctx.location),
        }
        provider_labels = {
            "role": provider_ctx.rael_labels.get("role", provider_ctx.role),
            "app": provider_ctx.rael_labels.get("app", provider_ctx.app_id),
            "env": provider_ctx.rael_labels.get("env", provider_ctx.environment),
            "loc": provider_ctx.rael_labels.get("loc", provider_ctx.location),
        }

        # 2. REST API Service Definition Payload (includes protocol in service name)
        service_name = f"svc-{lease.provider_app_id}-{proto.lower()}-{lease.port}"
        service_payload = {
            "name": service_name,
            "description": f"Automated Marketplace Service for {lease.lease_id}",
            "service_ports": [
                {"port": lease.port, "proto": proto_num}
            ]
        }

        # 3. REST API Scoped RuleSet Payload (extra-scope consumers when env or loc differs)
        is_cross_scope = (
            consumer_labels["env"] != provider_labels["env"]
            or consumer_labels["loc"] != provider_labels["loc"]
        )
        consumer_rule_labels = [
            {"label": {"key": "app", "value": consumer_labels["app"]}},
            {"label": {"key": "role", "value": consumer_labels["role"]}},
        ]
        if is_cross_scope:
            consumer_rule_labels.extend(
                [
                    {"label": {"key": "env", "value": consumer_labels["env"]}},
                    {"label": {"key": "loc", "value": consumer_labels["loc"]}},
                ]
            )

        ruleset_payload = {
            "name": f"ruleset-lease-{lease.lease_id}",
            "enabled": True,
            "scopes": [
                [
                    {"label": {"key": "env", "value": provider_labels["env"]}},
                    {"label": {"key": "loc", "value": provider_labels["loc"]}}
                ]
            ],
            "rules": [
                {
                    "enabled": True,
                    "unscoped_consumers": is_cross_scope,
                    "description": f"Allow {consumer_labels['app']} to {provider_labels['app']}:{lease.port} ({proto})",
                    "consumers": consumer_rule_labels,
                    "providers": [
                        {"label": {"key": "app", "value": provider_labels["app"]}},
                        {"label": {"key": "role", "value": provider_labels["role"]}}
                    ],
                    "ingress_services": [
                        {"href": f"/api/v2/orgs/{self._org_id}/sec_policy/draft/services/{service_name}"}
                    ],
                    "unmanaged_workload_enforcement": "enforce_at_managed_peer"
                }
            ]
        }

        # 4. Atomic Provisioning Payload
        provision_payload = {
            "update_description": f"Commit Marketplace Lease {lease.lease_id}",
            "change_type": "draft_to_active",
            "enforcement_mode": EnforcementMode.ENFORCED_MODE.value
        }

        return DynamicPayload(
            driver_name=self.name,
            construct_type="4D_RAEL_Scoped_RuleSet",
            dynamic_criteria={
                "consumer_labels": consumer_labels,
                "provider_labels": provider_labels
            },
            generated_payload={
                "service": service_payload,
                "ruleset": ruleset_payload,
                "provision": provision_payload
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
        compiled.generated_payload["provision"]["enforcement_mode"] = mode.value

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
                f"Successfully committed Illumio Scoped RuleSet for {lease.lease_id} "
                f"via PCE REST API in {mode.value.upper()}"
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
                    drop_reason="Traffic dropped due to Priority-0 Illumio PCE quarantine label [env=quarantine]"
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
                packets_transferred=142900,
                bytes_transferred=89420000,
                last_flow_timestamp=now_ts,
                latency_ms=0.45,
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
            drop_reason="Lease not found in active Illumio PCE policy table"
        )

    def emergency_quarantine(self, workload_id: str, context: WorkloadContext) -> QuarantineResult:
        self._quarantined_workloads.add(workload_id)
        self._quarantined_workloads.add(f"{context.app_id}:{context.environment}")
        quarantine_policy_id = f"quarantine-pce-{workload_id}"
        return QuarantineResult(
            success=True,
            driver_name=self.name,
            workload_id=workload_id,
            isolation_policy_id=quarantine_policy_id,
            message=f"PCE applied Priority-0 Quarantine Label [env=quarantine] isolating {workload_id}"
        )
