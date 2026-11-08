# Illumio Integration, Nautobot SSoT Synchronization & Telemetry Feedback Architecture

**Document Version:** 1.0.0  
**Date:** Wednesday, 16 September 2026  
**Status:** Architectural Investigation & Technical Evaluation  
**Target Scope:** Multi-OS Microsegmentation (Windows, Linux, AWS, Azure, ESXi) • SSoT Synergy • Policy Compilation • Closed-Loop Telemetry  

---

## 1. Executive Architecture Summary

This architectural blueprint evaluates the integration of **Illumio Core (Policy Compute Engine - PCE)** into the **Enterprise Network Automation & Distributed Firewall Platform**.

The architecture preserves **Nautobot as the Master Single Source of Truth (SSoT)** for enterprise inventory, IPAM, and application intent, while positioning Illumio as a high-performance **Tier 4 Workload Enforcement Point** specializing in heterogeneous operating system microsegmentation (notably Windows Server WFP, bare-metal Linux, and multi-cloud virtual machines).

![Illumio PCE Integration, Nautobot SSoT & Telemetry Feedback Architecture](assets/illumio_nautobot_sync_and_telemetry_architecture.jpg)
*Figure 1: Illumio PCE Integration, Nautobot SSoT & Telemetry Feedback Architecture (Vector SVG: [assets/illumio_nautobot_sync_and_telemetry_architecture.svg](assets/illumio_nautobot_sync_and_telemetry_architecture.svg), Mermaid Source: [docs/diagrams/illumio_nautobot_sync_and_telemetry_architecture.mmd](diagrams/illumio_nautobot_sync_and_telemetry_architecture.mmd)).*

```
+-----------------------------------------------------------------------------+
|                             NAUTOBOT MASTER SSOT                            |
| - Enterprise Workload Inventory (VMs, Bare-Metal, Containers)               |
| - IPAM (Prefixes, Subnets, Interfaces, FQDNs)                               |
| - Intent Tags: Application, Role, Environment, Location, Compliance Tier    |
+-----------------------------------------------------------------------------+
               |                                             ^
               | (1) Webhook / Sync Worker                   | (4) Flow Telemetry
               |     RAEL Label & Workload Push              |     Discovery & Auditing
               v                                             |
+-----------------------------------------------------------------------------+
|                             ILLUMIO PCE CONTROLLER                          |
| - Maintains Registered Workloads & Virtual Enforcement Nodes (VENs)         |
| - Computes Host-Level WFP (Windows) & nftables (Linux) Rulebases            |
| - Collects Live Socket Flow Telemetry via Illumination Engine               |
+-----------------------------------------------------------------------------+
               ^                                             |
               | (2) REST API                                | (3) Local In-Kernel
               |     Draft RuleSet Commit & Provision        |     Stateful Filtering
               |                                             v
+------------------------------------+      +---------------------------------+
| MARKETPLACE LEASE COMPILER         |      | HOST ENFORCEMENT FLEET (VENs)   |
| - ServiceSubscriptionLease YAML    |      | - Windows Servers (Native WFP)  |
| - In-Process OPA Wasm Pre-Flight   |      | - Linux Workloads (nftables)    |
| - Direct Illumio REST Driver       |      | - AWS EC2 & Azure Cloud VMs     |
+------------------------------------+      +---------------------------------+
```

---

## 2. Multi-OS & Multi-Cloud Enforcement Reality

There is frequent market confusion regarding Illumio's platform support across public cloud, Windows, and hypervisors. The technical reality across enterprise environments is defined below:

```
+---------------------------------------------------------------------------------------+
| Platform / OS          | Enforcement Engine         | Illumio Native Mechanism        |
+------------------------+----------------------------+---------------------------------+
| Windows Server         | In-Guest Kernel (WFP)      | Illumio Core VEN Agent (Native) |
| Linux (On-Prem)        | In-Guest Kernel (nftables) | Illumio Core VEN Agent (Native) |
| Linux on AWS (EC2)     | In-Guest Kernel / Cloud SG | VEN Agent AND/OR CloudSecure    |
| Linux on Azure (VM)    | In-Guest Kernel / Cloud NSG| VEN Agent AND/OR CloudSecure    |
| VMware NSX-T           | Hypervisor vNIC (VMkernel) | NOT Managed by Illumio (Bypassed)|
+---------------------------------------------------------------------------------------+
```

### 2.1 Linux Workloads (On-Prem, AWS EC2, and Azure VMs)
* **Full Operating System Parity:** Illumio runs natively on Linux across on-premises bare-metal, VMware ESXi VMs, AWS EC2 instances, and Azure VMs.
* **Distributions:** Amazon Linux (AL2, AL2023), Red Hat Enterprise Linux (RHEL 7/8/9), Rocky Linux, AlmaLinux, Ubuntu (20.04/22.04/24.04), Debian, SUSE Linux Enterprise Server (SLES), and Oracle Linux.
* **Enforcement Subsystem:** The Virtual Enforcement Node (VEN) programs the Linux kernel directly via **`nftables`** (or `iptables` / `ipset` on legacy kernels). The underlying cloud hypervisor is decoupled from rule execution.
* **Agentless Alternative (Illumio CloudSecure):** In AWS and Azure environments where agent deployment is prohibited, CloudSecure ingests VPC Flow Logs / NSG Flow Logs via cloud IAM and programs native AWS Security Groups or Azure Network Security Groups via cloud APIs.

### 2.2 Windows Server Fleet (Enterprise Strategic Value)
* **Supported Versions:** Windows Server 2012, 2012 R2, 2016, 2019, 2022, and 2025.
* **Enforcement Subsystem:** The VEN calls Microsoft's native in-kernel **Windows Filtering Platform (WFP)** API.
* **Architectural Advantage:** While Kubernetes eBPF (Cilium) and Linux firewalls cannot secure Windows Server fleets, Illumio provides identical label-based Zero-Trust isolation to Windows IIS web tiers, Active Directory controllers, and SQL Server clusters without requiring network hardware re-architecting.

### 2.3 VMware NSX-T vs. Illumio (Architectural Demarcation)
* **Illumio does NOT manage or configure VMware NSX-T Manager.**
* In an ESXi hypervisor environment:
  * **NSX-T DFW:** Enforces at the **hypervisor vNIC** (`vdr` filter in VMkernel). The VM guest OS has zero awareness of firewall inspection.
  * **Illumio Core:** Ignores the hypervisor completely and enforces inside the guest OS kernel via the VEN.
* **Coexistence Strategy:** While both can run concurrently on a VM, inspecting traffic twice adds processing overhead. In practice, enterprises either:
  1. Use **NSX-T** for VMware-resident VMs, and **Illumio** for non-ESXi environments (bare-metal, Windows, Nutanix AHV, and public cloud), or
  2. Use **Illumio** as the universal host microsegmentation agent across all workloads, allowing them to consolidate licensing and reduce hypervisor dependencies.

---

## 3. Nautobot SSoT to Illumio PCE Synchronization Pipeline

### 3.1 Authoritative Data Model Mapping

To prevent configuration drift and split-brain metadata, **Nautobot owns identity; Illumio owns enforcement execution**. 

Nautobot objects and custom tags map deterministically to Illumio's 4-dimensional **RAEL** (Role, Application, Environment, Location) label model:

| Nautobot Source Field | Illumio Label Dimension | Example Nautobot Value | Illumio PCE Label Object |
| :--- | :--- | :--- | :--- |
| `Device.role` / `VirtualMachine.role` | **Role (R)** | `worker`, `database`, `api` | `R: WORKER` |
| `CustomField: application_id` | **Application (A)** | `billing-worker`, `payment-gw`| `A: BILLING` |
| `CustomField: lifecycle_env` | **Environment (E)** | `production`, `staging`, `dev`| `E: PROD` |
| `Site.name` / `Location.name` | **Location (L)** | `dc-amsterdam`, `aws-eu-west-1`| `L: AMS-DC01` |
| `Interface.ip_addresses` | **Workload Interfaces** | `10.140.20.15/24` | Primary Workload Binding |

### 3.2 Synchronization Workflow & Event Handling

```
[Nautobot Lifecycle Event]
        | (Create / Update / Terminate Workload)
        v
[Nautobot Webhook / Redis Event Bus]
        |
        v
[Nautobot-to-Illumio Sync Worker (Celery / Python)]
        |
        +---> Query Nautobot GraphQL API (Context, IPAM, and Custom Tags)
        |
        +---> Query Illumio PCE REST API (Match Workload by Hostname / Interface UUID)
        |
        +---> State Reconciler:
        |       - Workload Exists: Re-evaluate and PUT updated RAEL label HREFs
        |       - New Workload: Create Unmanaged Workload record (pairing reservation)
        |       - Decommissioned Workload: Soft-delete / Revoke pairing token
        v
[Illumio PCE REST API: PUT /api/v2/orgs/{org_id}/workloads/{uuid}]
```

* **Near-Real-Time Webhooks (< 5 Seconds):** Workload metadata updates in Nautobot emit webhooks to the sync worker, updating labels in Illumio PCE immediately.
* **Nightly Reconciliation Job (02:00 UTC):** A scheduled task calculates cryptographic hashes of all workload metadata across both systems, automatically repairing any manual drift introduced in the Illumio GUI.

---

## 4. Intent Compilation: Direct REST Driver vs. Aerleon Compiler

### 4.1 Comparison Analysis

| Dimension | Aerleon Approach | Direct Marketplace REST Driver |
| :--- | :--- | :--- |
| **Data Philosophy** | Network Object / IP Prefix (`.pol`) | Multidimensional Labels (`ServiceSubscriptionLease`) |
| **Output Type** | Static text / CLI files | Stateful REST API payloads |
| **Illumio Mapping** | Flattens intents to static IP Lists | Preserves semantic RAEL Labels |
| **Implementation Effort** | Medium (2–3 weeks to write generator) | **Low (3–5 days direct API client)** |
| **Architectural Verdict** | Sub-optimal impedance mismatch | **Recommended Pattern** |

### 4.2 Declarative Intent to Illumio PCE API Transaction

When a consumer subscribes to a service in Developer Portal Marketplace (Backstage) IDP, the Marketplace synthesizes a `ServiceSubscriptionLease`:

```yaml
apiVersion: firewall.marketplace/v1alpha1
kind: ServiceSubscriptionLease
metadata:
  leaseId: "lease-4821"
  leaseDurationDays: 90
spec:
  consumer:
    appId: "billing"
    environment: "prod"
    selector:
      role: "worker"
  provider:
    serviceId: "payment-gateway"
    environment: "prod"
    port: 8443
    protocol: "TCP"
  governance:
    complianceTier: "PCI-DSS-4.0"
```

The Direct Marketplace REST Driver translates this lease into three atomic API operations:

#### Step 1: Ensure Target Service Definition
```http
POST /api/v2/orgs/1/sec_policy/draft/services
Content-Type: application/json

{
  "name": "svc_tcp_8443_payment",
  "description": "Managed by Firewall Marketplace - Lease 4821",
  "service_ports": [
    {
      "port": 8443,
      "proto": 6
    }
  ]
}
```

#### Step 2: Create Scoped RuleSet with Consumes/Provides Semantics
```http
POST /api/v2/orgs/1/sec_policy/draft/rule_sets
Content-Type: application/json

{
  "name": "RS_Lease-4821_Billing_to_Payment",
  "scopes": [
    [
      { "label": { "href": "/api/v2/orgs/1/labels/env_prod" } }
    ]
  ],
  "rules": [
    {
      "enabled": true,
      "description": "Auto-derived for Lease 4821",
      "services": [
        { "href": "/api/v2/orgs/1/sec_policy/draft/services/svc_tcp_8443_payment" }
      ],
      "consumers": [
        { "actors": "ams", "label": { "href": "/api/v2/orgs/1/labels/role_worker" } },
        { "actors": "ams", "label": { "href": "/api/v2/orgs/1/labels/app_billing" } }
      ],
      "providers": [
        { "actors": "ams", "label": { "href": "/api/v2/orgs/1/labels/app_payment" } }
      ]
    }
  ]
}
```

#### Step 3: Atomic Policy Provisioning
```http
POST /api/v2/orgs/1/sec_policy/draft/provision
Content-Type: application/json

{
  "change_description": "GitOps Lease 4821 Approved Deployment",
  "rule_sets": [
    { "href": "/api/v2/orgs/1/sec_policy/draft/rule_sets/{ruleset_id}" }
  ]
}
```

---

## 5. Closed-Loop Feedback: Illumination Telemetry Engine

![Illumio Closed-Loop Network Security Telemetry Engine](assets/illumio_closed_loop_telemetry_engine.jpg)
*Figure 2: Closed-Loop Network Security Telemetry Engine (Vector SVG: [assets/illumio_closed_loop_telemetry_engine.svg](assets/illumio_closed_loop_telemetry_engine.svg), Mermaid Source: [docs/diagrams/illumio_closed_loop_telemetry_engine.mmd](diagrams/illumio_closed_loop_telemetry_engine.mmd)).*

Illumio's **Illumination** engine captures real-time socket-level flow metrics from all VEN agents. The Marketplace harnesses this telemetry across three operational loops:

```
+-----------------------------------------------------------------------------+
|                          ILLUMIO ILLUMINATION TELEMETRY                     |
| - Records Flow Logs: Source IP, Dest IP, Port, Protocol, Process Name, Count|
+-----------------------------------------------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                         MARKETPLACE TELEMETRY INGEST                        |
+-----------------------------------------------------------------------------+
         |                             |                              |
         v                             v                              v
[Loop 1: Novel Connectivity]   [Loop 2: Active Canary]   [Loop 3: Zombie Pruning]
Discovers unmapped flows;     Validates that real       Detects zero traffic on 
proposes 1-click lease to     traffic passes before     leases > 60 days; flags 
service owners in Developer Portal Marketplace IDP.   completing workflow.      for automated sunset.
```

### 5.1 Loop 1: Novel Connectivity Discovery (Brownfield Acceleration)
* **Challenge:** Application owners in complex brownfield environments often do not know all ports and dependencies their applications use.
* **Mechanism:** When a workload is placed in Illumio **Test/Build Mode** (monitoring without dropping packets), Illumination captures all inter-workload flows.
* **Action:** The Marketplace Telemetry Ingest aggregates observed flows and automatically publishes a pre-populated `ServiceSubscriptionLease` proposal in Developer Portal Marketplace (Backstage) IDP:
  > *"Discovered: Billing-Worker communicating with Payment-Gateway on TCP/8443 (1,240 connections observed in last 24h). Click here to formalize this into an approved 90-day Lease."*

### 5.2 Loop 2: Canary Verification & Circuit Breakers
* **Challenge:** After deploying a security rule, NetOps teams typically rely on user outage reports to verify reachability.
* **Mechanism:** Upon provisioning a new ruleset, the Marketplace monitors Illumio's `/traffic_flows` API for 300 seconds.
* **Action:** Once the first authorized packet is logged as `policy_decision: allowed`, the lease state updates to **Active & Verified**. If connection drops spike or zero traffic is seen within a configurable trial period, the deployment alerts SecOps automatically.

### 5.3 Loop 3: Zombie Lease Pruning & Rule Lifecycle Governance
* **Challenge:** Legacy firewall rulebases suffer from rule accretion because teams are hesitant to delete rules that might still be needed.
* **Mechanism:** The Marketplace inspects Illumination flow counters against active leases every 30 days.
* **Action:** If a lease records zero active connections across a 30-day period:
  1. An automated notice is sent to application owners in Developer Portal Marketplace IDP.
  2. If unacknowledged after 14 days, the rule is moved to an Illumio "Safety Hold" log-only state.
  3. If still unused, the rule is pruned automatically, reclaiming host kernel memory and eliminating dormant attack surface.

---

## 6. Aerleon vs. Illumio PCE: Overlap & Functional Boundary Analysis

On the surface, **Aerleon and Illumio PCE appear to have significant functional overlap**: both accept high-level declarative intent ("Allow App A to talk to App B on Port 443") and automate firewall configuration. 

However, they operate at fundamentally different layers of the software and infrastructure stack:

```
+-----------------------------------------------------------------------------+
|                                AERLEON                                      |
| Type: Open-Source Stateless Compiler / Transpiler (CLI / Python Library)   |
+-----------------------------------------------------------------------------+
| • NO running daemon, NO server, NO database, NO GUI.                        |
| • NO agents installed on hosts.                                             |
| • NO traffic flow monitoring (cannot observe packets or connections).       |
| • Input: YAML / .pol files with network object definitions.                 |
| • Output: Static configuration files (Cisco ACL, NSX-T JSON, iptables,      |
|   Check Point CLI, Palo Alto XML).                                          |
| • Scope: Enormous multi-vendor breadth (15+ physical switch & firewall NOS). |
+-----------------------------------------------------------------------------+
                                     VS
+-----------------------------------------------------------------------------+
|                               ILLUMIO PCE                                   |
| Type: Commercial Stateful Controller + Host Agent Platform (SaaS / Cluster) |
+-----------------------------------------------------------------------------+
| • Stateful central cluster (PCE) with relational database and rich GUI/API. |
| • Mandatory endpoint agents (VENs) installed inside the guest OS.           |
| • Active traffic flow telemetry (Illumination maps live socket connections).|
| • Input: REST API calls manipulating dynamic multidimensional Labels (RAEL).|
| • Output: Heartbeat push directly programming host kernel (WFP / nftables). |
| • Scope: Deep host/OS microsegmentation (Windows, Linux, AIX, Solaris).     |
+-----------------------------------------------------------------------------+
```

### 6.1 Where They Overlap (Redundant Capabilities)
* **Host-Level Firewalling:** Both can program host operating system firewalls. Aerleon generates static `nftables` or `windows_advfirewall` scripts; Illumio dynamically injects rules into `nftables` and the `Windows Filtering Platform (WFP)`.
* **Verdict:** If an enterprise deploys Illumio across its server fleet, **Aerleon should NOT be used for host OS rules**. Using both on the same host creates conflicting rulebases.

### 6.2 Where They Do NOT Overlap (Distinct Architectural Niches)
* **Aerleon's Exclusive Moat:** Physical network infrastructure. Aerleon compiles line-rate TCAM ACLs for **Cisco NX-OS, Arista EOS, and Juniper**, as well as complex enterprise perimeter rulebases for **Check Point and Palo Alto**. Illumio cannot configure network switch ASICs or perimeter firewall appliances.
* **Illumio's Exclusive Moat:** Real-time socket flow visibility (Illumination), dynamic label-based grouping across heterogeneous operating systems (especially Windows Server), and automated active-flow telemetry feedback. Aerleon has no network awareness.

---

## 7. Hybrid End-to-End Walkthrough: Collaborative Multi-Target Enforcement

In a modern enterprise estate, traffic frequently transits multiple enforcement domains: container clusters, perimeter gateways, hypervisor overlays, and physical bare-metal servers.

![End-to-End Hybrid Multi-Platform Packet Flow](assets/hybrid_microsegmentation_multi_platform_architecture.jpg)
*Figure 3: End-to-End Hybrid Multi-Platform Packet Flow (Vector SVG: [assets/hybrid_microsegmentation_multi_platform_architecture.svg](assets/hybrid_microsegmentation_multi_platform_architecture.svg), Mermaid Source: [docs/diagrams/hybrid_microsegmentation_multi_platform_architecture.mmd](diagrams/hybrid_microsegmentation_multi_platform_architecture.mmd)).*

### 7.1 The End-to-End Hybrid Transaction
* **Consumer:** Microservice running in Kubernetes on **AWS EKS**.
* **Perimeter:** Enterprise ingress DMZ secured by a **Check Point Security Gateway**.
* **Mid-Tier:** API Processing Service running on **VMware ESXi** virtual machines.
* **Data-Tier:** Core Transaction Database running on a bare-metal **Windows Server 2022** physical cluster.

```
[ KUBERNETES POD ]
(AWS EKS / On-Prem)
       |
       |  1. Egress enforcement at pod socket
       |     Target: Cilium eBPF (CiliumNetworkPolicy)
       v
[ CLOUD / PERIMETER ]
(AWS VPC / Check Point)
       |
       |  2. Cloud Security Group & Perimeter inspection
       |     Target: AWS Security Group + Check Point Gateway (Compiled by Aerleon)
       v
[ PRIVATE DC OVERLAY ]
(VMware ESXi Cluster)
       |
       |  3. Hypervisor vNIC line-rate microsegmentation
       |     Target: VMware NSX-T DFW (Compiled by Aerleon: Applied To SG_PAYMENT_API)
       v
[ PHYSICAL BARE-METAL ]
(Windows Server 2022 DB)
          4. Host-level in-kernel enforcement
             Target: Illumio VEN Agent via WFP (Orchestrated by Illumio PCE)
```

### 7.2 Multi-Target Compilation Dispatch

When a developer subscribes via the Self-Service Marketplace, the **Marketplace Engine** evaluates the Two-Tier Transit Path Vector and simultaneously synthesizes target-specific instructions:

```yaml
# Single Input Lease (leases/lease-9901.yaml)
apiVersion: firewall.marketplace/v1alpha1
kind: ServiceSubscriptionLease
metadata:
  leaseId: "lease-9901"
spec:
  consumer: { appId: "billing-worker", environment: "prod" }
  provider: { serviceId: "oracle-core-db", environment: "prod", port: 1521, protocol: "TCP" }
```

1. **Target 1 (Cilium eBPF in EKS):** Compiles a `CiliumNetworkPolicy` opening egress from `app=billing-worker` pods to the perimeter gateway.
2. **Target 2 (Check Point Perimeter via Aerleon):** Aerleon compiles `mgmt_cli add-access-rule` syntax permitting TCP/1521 from the EKS NAT CIDR to the ESXi Mid-Tier NAT address.
3. **Target 3 (VMware NSX-T DFW via Aerleon):** Aerleon compiles scoped NSX-T Policy JSON (`Applied To: /infra/domains/default/groups/grp_payment_api`) permitting transit to the database subnet.
4. **Target 4 (Illumio PCE REST Driver):** Dispatches a Scoped RuleSet to Illumio PCE:
   * **Consumers:** `Label:App=billing-worker` (or IP List of incoming ESXi transit nodes)
   * **Providers:** `Label:App=oracle-core-db` + `Label:Role=database`
   * **Action:** Programs Windows Server in-kernel **Windows Filtering Platform (WFP)** on Port 1521.

---

## 8. Master Platform & Solution Comparison Matrix

| Capability / Dimension | **Aerleon** | **Illumio Core (PCE + VEN)** | **VMware NSX-T DFW** | **Cilium eBPF** | **Cloud Native (AWS SG / Azure NSG)** | **Perimeter (Check Point / Palo Alto)** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Category** | Declarative Intent Compiler | Workload Microsegmentation | Hypervisor Microsegmentation | Cloud-Native CNI & Service Mesh | Cloud Virtual Network Security | Stateful Perimeter Gateway |
| **Architecture Type** | Stateless CLI / Transpiler | Central Controller + Host Agent | In-Kernel ESXi VMkernel Module | In-Kernel Linux eBPF Program | Cloud Hypervisor Nitro/VNet Fabric | Physical / Virtual Security Appliance |
| **Endpoint Agent Needed?** | ❌ **No** | ⚠️ **Yes (VEN)** | ❌ **No** (In hypervisor) | ⚠️ **Yes** (DaemonSet pod per node)| ❌ **No** (Hypervisor offloaded) | ❌ **No** (Bump in the wire) |
| **Linux (Bare-Metal)** | Native `nftables`/`iptables` | **Native (`nftables`)** | ❌ Unsupported (Needs ESXi) | Host Firewall mode (eBPF) | ❌ Unsupported (Cloud only) | Routed hop only |
| **Linux (AWS EC2 / Azure VM)**| Terraform / CLI syntax | **Native (VEN or CloudSecure)** | NSX Cloud (Heavyweight agent) | EKS / AKS CNI | **Native (Nitro / VNet fabric)** | Virtual appliance (VM-Series / CloudGuard) |
| **Windows Server (Bare-Metal/Cloud)**| `windows_advfirewall` (Static) | **Native (WFP API)** | ❌ Unsupported (Needs ESXi) | ❌ **No Windows eBPF parity** | **Native (Cloud SG)** | Routed hop only |
| **VMware ESXi VMs** | **Native NSX-T Policy JSON** | In-Guest VEN | **Native (dvFilter / vsip in VMkernel)**| Guest K8s only | ❌ Unsupported (On-prem) | Routed hop only |
| **Non-ESXi Hypervisors (Nutanix AHV, KVM)**| Native OS scripts only | **Native (In-Guest VEN)** | ❌ Unsupported (Strict ESXi lock-in)| K8s nodes only | ❌ Unsupported | Routed hop only |
| **Kubernetes Containers** | K8s NetworkPolicy YAML | Illumio for Containers (C-VEN)| Antrea / NSX Container Plugin | **Native (Line-rate eBPF)** | EKS VPC CNI Security Groups | Ingress / Egress Gateway only |
| **Hardware Switches (Cisco / Arista)**| **Native (Line-rate TCAM ACLs)** | ❌ **Unsupported** | ❌ Unsupported (L2/L3 overlay only) | ❌ Unsupported | ❌ Unsupported | Routed hop only |
| **Perimeter Inspection (L4–L7 / IPS)**| **Native (Check Point / Palo Alto)**| ❌ Unsupported (East-West only) | Distributed IDS/IPS (Add-on) | Cilium L7 Envoy Proxy | AWS Network Firewall / Azure FW | **Native Core Moat (Deep DPI / Threat)**|
| **Live Traffic Flow Telemetry** | ❌ None (Offline only) | **Native (Illumination Map)**| vRealize / NSX Intelligence | **Native (Hubble eBPF Stream)** | VPC Flow Logs (CloudWatch / S3) | SmartConsole / Panorama Logs |
| **Licensing Model** | **Free / Open-Source (Apache 2.0)**| Commercial (Per Workload/Yr) | Commercial (Per CPU/Core/Yr) | Open-Source (Cilium) / Enterprise | Pay-as-you-go (Cloud billing) | Commercial Appliance + Support |

---

## 9. Architectural Conclusions & Strategic Recommendations

1. **Nautobot Remains the SSoT:** Nautobot must remain the master authority for enterprise IPAM, network topology, and application metadata. Both Aerleon and Illumio draw their inventory models from Nautobot.
2. **Clear Boundary Between Aerleon and Illumio:**
   * Use **Aerleon** for stateless configuration compilation to **network hardware** (Cisco NX-OS, Arista EOS line-rate TCAM), **perimeter firewalls** (Check Point, Palo Alto), and **VMware NSX-T Policy JSON**.
   * Use **Illumio** for stateful host-level microsegmentation where agents can be deployed (**Windows Server WFP, bare-metal Linux, and heterogeneous multi-cloud VMs**).
3. **Cilium for Container Workloads:** Inside Kubernetes/OpenShift clusters, Cilium eBPF provides unparalleled performance and L7 socket awareness, outperforming legacy iptables and hypervisor inspection.
4. **Marketplace as Unified Control Plane:** The Self-Service Developer Marketplace abstracts all four underlying targets (Aerleon, Illumio, NSX-T, Cilium) behind a single, vendor-neutral `ServiceSubscriptionLease` contract. Application teams never need to know which underlying engine enforces their connectivity.
