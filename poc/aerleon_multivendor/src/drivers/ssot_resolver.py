#!/usr/bin/env python3
"""
==============================================================================
Nautobot SSoT Dynamic Metadata Resolver
==============================================================================
Resolves application IDs into dynamic workload metadata, 4D RAEL labels,
VM security tags, and physical hosting fabrics.
==============================================================================
"""

import copy
from typing import Dict, Optional
from .base import WorkloadContext, FabricType


class NautobotSSoTResolver:
    """
    Mock Nautobot Single Source of Truth (SSoT) resolving application
    contexts and dynamic metadata from the enterprise CMDB.
    """

    def __init__(self):
        self._inventory: Dict[str, WorkloadContext] = {}
        self._seed_default_inventory()

    def _seed_default_inventory(self):
        # 1. Bare-metal Windows physical cluster (Target for Illumio)
        self.register_workload(
            WorkloadContext(
                app_id="claims-processing",
                environment="prod",
                role="worker",
                fabric_type=FabricType.BARE_METAL,
                ip_address="10.20.10.45",
                location="dc-ams01",
                tags={"os": "windows-server-2022", "cluster": "win-clus-01"},
                rael_labels={
                    "role": "worker",
                    "app": "claims-processing",
                    "env": "prod",
                    "loc": "dc-ams01"
                }
            )
        )

        # 2. Bare-metal SQL Server Database (Target for Illumio)
        self.register_workload(
            WorkloadContext(
                app_id="policy-database",
                environment="prod",
                role="database",
                fabric_type=FabricType.BARE_METAL,
                ip_address="10.20.20.80",
                location="dc-ams01",
                tags={"os": "windows-server-2022", "engine": "mssql-2022"},
                rael_labels={
                    "role": "database",
                    "app": "policy-database",
                    "env": "prod",
                    "loc": "dc-ams01"
                }
            )
        )

        # 3. VMware ESXi Virtual Machine (Target for NSX-T DFW)
        self.register_workload(
            WorkloadContext(
                app_id="crm-frontend",
                environment="prod",
                role="web",
                fabric_type=FabricType.ESXI_VM,
                ip_address="10.30.10.15",
                location="dc-rtd02",
                tags={
                    "nsxt_tag": "AP-CRM-FRONTEND",
                    "hypervisor": "esxi-cluster-04",
                    "vcenter": "vc-prod-01.corp"
                },
                rael_labels={
                    "role": "web",
                    "app": "crm-frontend",
                    "env": "prod",
                    "loc": "dc-rtd02"
                }
            )
        )

        # 4. Containerized Microservice in Kubernetes (Target for Cilium eBPF)
        self.register_workload(
            WorkloadContext(
                app_id="payment-api",
                environment="prod",
                role="api",
                fabric_type=FabricType.K8S_POD,
                ip_address="172.24.4.100",
                location="aws-eu-central-1",
                tags={"k8s_cluster": "eks-prod-01", "namespace": "payments"},
                rael_labels={
                    "role": "api",
                    "app": "payment-api",
                    "env": "prod",
                    "loc": "aws-eu-central-1"
                }
            )
        )

        # 5. External Perimeter Edge Partner (Target for Aerleon Gateway)
        self.register_workload(
            WorkloadContext(
                app_id="partner-gateway",
                environment="ext",
                role="gateway",
                fabric_type=FabricType.PERIMETER_GATEWAY,
                ip_address="198.51.100.25",
                location="dmz-border",
                tags={"zone": "dmz", "device": "checkpoint-cluster-01"},
                rael_labels={
                    "role": "gateway",
                    "app": "partner-gateway",
                    "env": "ext",
                    "loc": "dmz-border"
                }
            )
        )

    def register_workload(self, context: WorkloadContext):
        key = f"{context.app_id}:{context.environment}"
        self._inventory[key] = copy.deepcopy(context)

    def resolve_workload(self, app_id: str, environment: str) -> Optional[WorkloadContext]:
        key = f"{app_id}:{environment}"
        ctx = self._inventory.get(key)
        return copy.deepcopy(ctx) if ctx is not None else None
