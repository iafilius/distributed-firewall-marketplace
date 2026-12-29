#!/usr/bin/env python3
"""
==============================================================================
Enforcement Manager: Dynamic Auto-Selection & Dispatch Engine
==============================================================================
Coordinates multi-vendor drivers, inspects Nautobot SSoT metadata, and
automatically dispatches declarative leases to the optimal enforcement point.
==============================================================================
"""

from typing import List, Dict, Optional
from .base import (
    ActiveTrafficSafetyHoldError,
    IEnforcementDriver,
    WorkloadContext,
    ServiceSubscriptionLease,
    EnforcementMode,
    ProvisionResult,
    FlowTelemetryResult,
    QuarantineResult,
)
from .ssot_resolver import NautobotSSoTResolver


class EnforcementManager:
    """
    Central orchestration engine that dynamically binds declarative intent
    to appropriate commercial and cloud-native enforcement drivers.
    """

    def __init__(self, ssot_resolver: Optional[NautobotSSoTResolver] = None):
        self._ssot = ssot_resolver or NautobotSSoTResolver()
        self._drivers: Dict[str, IEnforcementDriver] = {}
        self._lease_driver_index: Dict[str, List[str]] = {}

    def register_driver(self, driver: IEnforcementDriver):
        """Registers an enforcement driver with the manager."""
        self._drivers[driver.name] = driver

    def get_driver(self, name: str) -> Optional[IEnforcementDriver]:
        return self._drivers.get(name)

    def select_drivers_for_workloads(
        self,
        consumer_ctx: WorkloadContext,
        provider_ctx: WorkloadContext
    ) -> List[IEnforcementDriver]:
        """
        Dynamically selects all enforcement drivers needed for BOTH provider
        and consumer fabrics (deduplicated), plus the perimeter gateway driver
        whenever traffic crosses a fabric, location, or environment boundary.
        """
        selected: List[IEnforcementDriver] = []

        # 1. Select all supporting drivers for BOTH provider and consumer workloads
        for target_ctx in (provider_ctx, consumer_ctx):
            for driver in self._drivers.values():
                if driver.supports_workload(target_ctx) and driver not in selected:
                    selected.append(driver)

        # 2. If provider and consumer cross a physical perimeter / DMZ / fabric / env boundary,
        # ensure perimeter gateway driver is also included
        is_cross_boundary = (
            consumer_ctx.fabric_type != provider_ctx.fabric_type
            or consumer_ctx.location != provider_ctx.location
            or consumer_ctx.environment != provider_ctx.environment
        )

        if is_cross_boundary:
            perimeter_driver = self.get_driver("aerleon-perimeter")
            if perimeter_driver and perimeter_driver not in selected:
                selected.append(perimeter_driver)

        # 3. Fallback to perimeter driver if no specific workload driver matched
        if not selected:
            fallback = self.get_driver("aerleon-perimeter")
            if fallback:
                selected.append(fallback)

        return selected

    def dispatch_lease(
        self,
        lease: ServiceSubscriptionLease,
        mode: EnforcementMode = EnforcementMode.ENFORCED_MODE
    ) -> List[ProvisionResult]:
        """
        Resolves metadata from Nautobot SSoT and provisions the policy across
        all dynamically selected enforcers with atomic rollback on partial
        failure and stale-driver pruning on re-dispatch.
        """
        consumer_ctx = self._ssot.resolve_workload(lease.consumer_app_id, lease.consumer_env)
        provider_ctx = self._ssot.resolve_workload(lease.provider_app_id, lease.provider_env)

        if not consumer_ctx or not provider_ctx:
            raise ValueError(
                f"Failed to resolve workloads from Nautobot SSoT: "
                f"consumer={lease.consumer_app_id}:{lease.consumer_env}, "
                f"provider={lease.provider_app_id}:{lease.provider_env}"
            )

        target_drivers = self.select_drivers_for_workloads(consumer_ctx, provider_ctx)
        if not target_drivers:
            raise RuntimeError(
                f"No registered enforcement driver can enforce lease '{lease.lease_id}'"
            )

        previous_drivers = list(self._lease_driver_index.get(lease.lease_id, []))
        results: List[ProvisionResult] = []
        provisioned_drivers: List[IEnforcementDriver] = []

        try:
            for driver in target_drivers:
                res = driver.provision_lease(lease, consumer_ctx, provider_ctx, mode=mode)
                if not res.success:
                    raise RuntimeError(
                        f"Driver '{driver.name}' failed to provision lease '{lease.lease_id}': {res.message}"
                    )
                results.append(res)
                provisioned_drivers.append(driver)
        except Exception:
            # Roll back any drivers already provisioned in this dispatch batch
            for prov_driver in reversed(provisioned_drivers):
                try:
                    prov_driver.revoke_lease(lease.lease_id)
                except Exception:
                    pass
            raise

        new_driver_names = [d.name for d in provisioned_drivers]
        stale_drivers = [name for name in previous_drivers if name not in new_driver_names]
        for stale_name in stale_drivers:
            stale_driver = self.get_driver(stale_name)
            if stale_driver:
                stale_driver.revoke_lease(lease.lease_id)

        self._lease_driver_index[lease.lease_id] = new_driver_names
        return results

    def revoke_lease(self, lease_id: str, *, force: bool = False) -> Dict[str, bool]:
        """
        Revokes a lease across ONLY the drivers that currently enforce it.

        Circuit Breaker (SAFETY_HOLD_ACTIVE_TRAFFIC):
          When force=False, polls active telemetry first. If ANY enforcing
          driver reports packets_transferred > 0, halts destruction and raises
          ActiveTrafficSafetyHoldError with zero calls to driver.revoke_lease().
        """
        if lease_id not in self._lease_driver_index:
            return {}

        if not force:
            reports = self.query_telemetry(lease_id)
            if any(r.packets_transferred > 0 for r in reports):
                observed_packets = max(r.packets_transferred for r in reports)
                raise ActiveTrafficSafetyHoldError(lease_id, observed_packets)

        status: Dict[str, bool] = {}
        driver_names = list(self._lease_driver_index[lease_id])

        for name in driver_names:
            driver = self.get_driver(name)
            if driver:
                status[name] = driver.revoke_lease(lease_id)

        del self._lease_driver_index[lease_id]
        return status

    def query_telemetry(self, lease_id: str, time_window_hours: int = 24) -> List[FlowTelemetryResult]:
        """Queries telemetry ONLY across drivers currently enforcing the lease."""
        driver_names = self._lease_driver_index.get(lease_id, [])
        reports: List[FlowTelemetryResult] = []

        for name in driver_names:
            driver = self.get_driver(name)
            if driver:
                reports.append(driver.query_telemetry(lease_id, time_window_hours=time_window_hours))

        return reports

    def emergency_quarantine(self, app_id: str, environment: str) -> List[QuarantineResult]:
        """
        Triggers Priority-0 emergency quarantine across all relevant drivers for
        a compromised workload. Falls back to aerleon-perimeter when no
        workload-specific driver matches, and fails closed with RuntimeError if
        zero drivers can isolate the workload.
        """
        workload_ctx = self._ssot.resolve_workload(app_id, environment)
        if not workload_ctx:
            raise ValueError(f"Workload {app_id}:{environment} not found in Nautobot SSoT")

        results: List[QuarantineResult] = []
        workload_id = f"{app_id}-{environment}"

        for driver in self._drivers.values():
            if driver.supports_workload(workload_ctx):
                results.append(driver.emergency_quarantine(workload_id, workload_ctx))

        if not results:
            perimeter_driver = self.get_driver("aerleon-perimeter")
            if perimeter_driver:
                results.append(perimeter_driver.emergency_quarantine(workload_id, workload_ctx))

        if not results:
            raise RuntimeError(
                f"Fail-closed quarantine error: no registered enforcement driver can isolate "
                f"workload '{workload_id}' (fabric={workload_ctx.fabric_type.value})."
            )

        return results
