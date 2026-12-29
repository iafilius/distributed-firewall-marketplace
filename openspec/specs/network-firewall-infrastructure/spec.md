## Purpose
Provides high-performance, minimal-footprint policy enforcement across hypervisors, perimeter gateways, public cloud environments, and container platforms.

## Requirements

### Requirement: Workload-Targeted Minimal-Footprint Scoping
Microsegmentation rules in VMware NSX-T MUST be scoped selectively to participating workload Security Groups (`Applied To: SG_NAME`), reducing ESXi kernel rule instances by > 99%.

#### Scenario: Scoped rule enforcement
- **WHEN** a micro-segmentation policy is pushed to NSX-T
- **THEN** it compiles exclusively into the `vsip` filter table of relevant VM vNICs, leaving unrelated hypervisor filters empty

#### Scenario: ESXi host memory preservation
- **WHEN** 10,000+ workload rules are defined in the global rule repository
- **THEN** an individual ESXi host running 20 VMs maintains fewer than 50 active rules in kernel memory

### Requirement: In-Kernel Sub-5µs Packet Evaluation
East-West packet filtering SHALL occur within the hypervisor kernel (`vsip` / `dvFilter` module) at line rate without hairpinning through virtual firewall appliances.

#### Scenario: East-West line rate filtering
- **WHEN** traffic flows between two virtual machines on the same or adjacent ESXi hosts
- **THEN** stateful packet inspection evaluates in < 5µs directly inside the kernel datapath

#### Scenario: Elimination of virtual firewall appliances
- **WHEN** inter-VLAN and intra-VLAN East-West traffic flows
- **THEN** packets traverse hypervisor memory directly without transiting Check Point virtual appliances

### Requirement: Multi-Cloud Security Group Orchestration
The enforcement layer SHALL synchronize abstract security policies into native AWS Security Groups / Network Firewall and Azure NSGs / Azure Firewall.

#### Scenario: Cloud security group deployment
- **WHEN** an abstract policy applies to AWS or Azure workloads
- **THEN** the compiler pushes corresponding native security group rules via cloud APIs

#### Scenario: Hybrid policy consistency
- **WHEN** an application tier spans on-premises ESXi VMs and AWS EC2 instances
- **THEN** identical security filtering logic is enforced across both NSX-T DFW and AWS Security Groups

### Requirement: Kubernetes & Container eBPF Microsegmentation
The platform SHALL compile declarative security intent into native Kubernetes `NetworkPolicy` and `CiliumNetworkPolicy` manifests for containerized application tiers (OpenShift, EKS, AKS).

#### Scenario: Cross-domain Pod-to-VM microsegmentation
- **WHEN** a container pod in an OpenShift or EKS cluster requires access to an on-premises database VM
- **THEN** the platform compiles matching Cilium eBPF policies inside Kubernetes and scoped `vsip` DFW rules on the ESXi hypervisor

#### Scenario: Pod label dynamic synchronization
- **WHEN** a container pod spins up with labels (`app: order-service`, `env: prod`)
- **THEN** eBPF socket filters dynamically enforce ingress/egress policies with sub-microsecond latency without iptables chain bloat
