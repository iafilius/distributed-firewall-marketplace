#!/usr/bin/env python3
"""
==============================================================================
Pluggable Enforcement Driver Framework: Base Contracts & Data Models
==============================================================================
Defines the uniform IEnforcementDriver interface and data models for
commercial and cloud-native firewall targets (Illumio, NSX-T DFW, Aerleon).
==============================================================================
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Any


class ActiveTrafficSafetyHoldError(RuntimeError):
    """
    Raised by EnforcementManager.revoke_lease() when active traffic is observed
    on a lease and force=False (SAFETY_HOLD_ACTIVE_TRAFFIC circuit breaker).
    """

    def __init__(self, lease_id: str, total_packets: int, message: Optional[str] = None):
        self.lease_id = lease_id
        self.total_packets = total_packets
        self.state = "SAFETY_HOLD_ACTIVE_TRAFFIC"
        super().__init__(
            message
            or (
                f"SAFETY_HOLD_ACTIVE_TRAFFIC: Refusing to revoke active lease '{lease_id}' "
                f"with {total_packets:,} observed packets. Pass force=True to override."
            )
        )


class FabricType(Enum):
    BARE_METAL = "bare-metal"
    ESXI_VM = "esxi-vm"
    K8S_POD = "k8s-pod"
    PERIMETER_GATEWAY = "perimeter-gateway"
    CLOUD_VPC = "cloud-vpc"


class EnforcementMode(Enum):
    TEST_MODE = "test-mode"          # Passive audit/illumination without packet drops
    ENFORCED_MODE = "enforced-mode"  # Active block/quarantine enforcement


class ConnectionState(Enum):
    ESTABLISHED = "ESTABLISHED"
    DROPPED = "DROPPED"
    DORMANT = "DORMANT"
    UNREACHABLE = "UNREACHABLE"


@dataclass
class WorkloadContext:
    app_id: str
    environment: str
    role: str
    fabric_type: FabricType
    ip_address: Optional[str] = None
    location: str = "dc-ams01"
    tags: Dict[str, str] = field(default_factory=dict)
    rael_labels: Dict[str, str] = field(default_factory=dict)


@dataclass
class ServiceSubscriptionLease:
    lease_id: str
    consumer_app_id: str
    consumer_env: str
    provider_app_id: str
    provider_env: str
    port: int
    protocol: str = "TCP"
    compliance_tier: str = "Standard"
    duration_days: int = 90


@dataclass
class DynamicPayload:
    driver_name: str
    construct_type: str
    dynamic_criteria: Dict[str, Any]
    generated_payload: Dict[str, Any]


@dataclass
class ProvisionResult:
    success: bool
    driver_name: str
    mode: EnforcementMode
    target_construct: str
    payload: Dict[str, Any]
    message: str


@dataclass
class FlowTelemetryResult:
    lease_id: str
    driver_name: str
    state: ConnectionState
    packets_transferred: int
    bytes_transferred: int
    last_flow_timestamp: str
    latency_ms: float
    drop_reason: Optional[str] = None


@dataclass
class QuarantineResult:
    success: bool
    driver_name: str
    workload_id: str
    isolation_policy_id: str
    message: str


class IEnforcementDriver(ABC):
    """
    Abstract Enforcement Driver Contract implemented by all commercial and
    native firewall enforcers.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Returns the unique identifier of the driver."""
        pass

    @property
    @abstractmethod
    def supported_fabrics(self) -> List[FabricType]:
        """Returns the workload hosting fabrics supported by this driver."""
        pass

    @abstractmethod
    def supports_workload(self, workload: WorkloadContext) -> bool:
        """Evaluates whether this driver is capable of enforcing on the given workload."""
        pass

    @abstractmethod
    def compile_dynamic_objects(
        self,
        lease: ServiceSubscriptionLease,
        consumer_ctx: WorkloadContext,
        provider_ctx: WorkloadContext
    ) -> DynamicPayload:
        """Compiles intent into vendor-specific dynamic objects (labels, tags, criteria)."""
        pass

    @abstractmethod
    def provision_lease(
        self,
        lease: ServiceSubscriptionLease,
        consumer_ctx: WorkloadContext,
        provider_ctx: WorkloadContext,
        mode: EnforcementMode = EnforcementMode.ENFORCED_MODE
    ) -> ProvisionResult:
        """Provisions the dynamic policy into the vendor control plane."""
        pass

    @abstractmethod
    def revoke_lease(self, lease_id: str) -> bool:
        """Prunes the dynamic policy rules from the vendor control plane."""
        pass

    @abstractmethod
    def query_telemetry(self, lease_id: str, time_window_hours: int = 24) -> FlowTelemetryResult:
        """Queries active socket telemetry from the vendor telemetry plane."""
        pass

    @abstractmethod
    def emergency_quarantine(self, workload_id: str, context: WorkloadContext) -> QuarantineResult:
        """Triggers Priority-0 instantaneous isolation across the local datapath."""
        pass
