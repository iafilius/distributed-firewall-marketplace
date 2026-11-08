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
    IEnforcementDriver,
    WorkloadContext,
    ServiceSubscriptionLease,
    EnforcementMode,
    ProvisionResult,
    FlowTelemetryResult,
    QuarantineResult,
    FabricType,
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
        Dynamically selects the enforcement drivers based on the hosting fabric
        of the provider and consumer workloads.
        """
        selected: List[IEnforcementDriver] = []

        # 1. Select primary workload enforcement driver based on provider fabric
        for driver in self._drivers.values():
            if driver.supports_workload(provider_ctx):
                selected.append(driver)
                break

        # 2. If provider and consumer cross a physical perimeter / DMZ boundary,
        # ensure perimeter gateway driver is also included
        is_cross_boundary = (
            consumer_ctx.fabric_type != provider_ctx.fabric_type or
            consumer_ctx.location != provider_ctx.location or
            consumer_ctx.environment != provider_ctx.environment
        )

        if is_cross_boundary:
            perimeter_driver = self.get_driver("aerleon-perimeter")
            if perimeter_driver and perimeter_driver not in selected:
                selected.append(perimeter_driver)

        # Fallback to perimeter driver if no specific workload driver matched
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
        all dynamically selected enforcers.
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
        results: List[ProvisionResult] = []
        driver_names: List[str] = []

        for driver in target_drivers:
            res = driver.provision_lease(lease, consumer_ctx, provider_ctx, mode=mode)
            results.append(res)
            driver_names.append(driver.name)

        self._lease_driver_index[lease.lease_id] = driver_names
        return results

    def revoke_lease(self, lease_id: str) -> Dict[str, bool]:
        """Revokes a lease across all drivers that enforced it."""
        status: Dict[str, bool] = {}
        driver_names = self._lease_driver_index.get(lease_id, list(self._drivers.keys()))

        for name in driver_names:
            driver = self.get_driver(name)
            if driver:
                status[name] = driver.revoke_lease(lease_id)

        if lease_id in self._lease_driver_index:
            del self._lease_driver_index[lease_id]

        return status

    def query_telemetry(self, lease_id: str, time_window_hours: int = 24) -> List[FlowTelemetryResult]:
        """Queries telemetry across all drivers enforcing the lease."""
        driver_names = self._lease_driver_index.get(lease_id, list(self._drivers.keys()))
        reports: List[FlowTelemetryResult] = []

        for name in driver_names:
            driver = self.get_driver(name)
            if driver:
                reports.append(driver.query_telemetry(lease_id, time_window_hours=time_window_hours))

        return reports

    def emergency_quarantine(self, app_id: str, environment: str) -> List[QuarantineResult]:
        """Triggers emergency quarantine across all relevant drivers for a compromised workload."""
        workload_ctx = self._ssot.resolve_workload(app_id, environment)
        if not workload_ctx:
            raise ValueError(f"Workload {app_id}:{environment} not found in Nautobot SSoT")

        results: List[QuarantineResult] = []
        workload_id = f"{app_id}-{environment}"

        for driver in self._drivers.values():
            if driver.supports_workload(workload_ctx):
                results.append(driver.emergency_quarantine(workload_id, workload_ctx))

        return results
