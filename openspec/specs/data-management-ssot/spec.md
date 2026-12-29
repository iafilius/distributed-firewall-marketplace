## Purpose
Establishes Nautobot as the authoritative Single Source of Truth for IPAM, dynamic workload tagging, device inventory, and network topology routing graphs.

## Requirements

### Requirement: Authoritative IPAM and Inventory Mastering
All network entities, including subnets, IP allocations, VLANs, interfaces, and device metadata, SHALL be mastered in Nautobot as the authoritative Single Source of Truth (SSoT).

#### Scenario: Subnet allocation and IP reservation
- **WHEN** a new subnet or IP assignment is requested
- **THEN** Nautobot issues the allocation and marks it authoritative across all network controllers

#### Scenario: Device and interface synchronization
- **WHEN** a physical switch or virtual hypervisor interface is provisioned
- **THEN** its operational state and MAC/IP bindings are recorded in Nautobot

### Requirement: Dynamic Workload Tagging and Group Synchronization
Workloads SHALL be tagged dynamically with metadata (`env`, `tier`, `compliance`). Group membership updates in the enforcement layer SHALL synchronize automatically without recompiling static firewall rules.

#### Scenario: Workload tag-based policy binding
- **WHEN** a VM is tagged with `tier: database` and `compliance: pci-dss`
- **THEN** it automatically inherits database security group protections across NSX-T and cloud security groups

#### Scenario: Real-time membership event synchronization
- **WHEN** a new VM instance is spun up with pre-approved tags
- **THEN** NSX-T Security Group membership updates dynamically in real-time without re-deploying global firewall policies

### Requirement: Two-Tier Topology Routing Graph Calculation
The system SHALL maintain an in-memory graph of network paths across physical underlays, virtual overlays, and public cloud VPCs to compute exact device traversal for any packet flow.

#### Scenario: Transited device pruning
- **WHEN** a flow is computed between two endpoints
- **THEN** the system pushes rules only to devices on the active transit path, eliminating untraversed rule pushes

#### Scenario: Multi-cloud transit path discovery
- **WHEN** traffic traverses from an on-premises VMware cluster to an AWS VPC
- **THEN** the graph identifies the local NSX-T DFW, core perimeter Check Point, and AWS Security Group as the sole required enforcement points
