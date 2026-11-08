# Composable Architecture Blueprint: Distributed Firewall Marketplace

This document outlines the **Composable Architecture** for the Distributed Firewall Marketplace, maximizing the reuse of battle-tested open-source components so that the platform team only builds custom "glue" logic where necessary.

---

## 1. High-Level System Architecture

![Eight Enterprise Security Zones and Microsegmentation Fabric](assets/eight_enterprise_zones_topology.jpg)

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 CUSTOM MARKETPLACE LAYER                               │
│  ┌──────────────────────────────────────────────────────────────────────────────────┐  │
│  │                            Marketplace Portal & API                              │  │
│  │        (Self-Service Access Requests, AP Code Catalog, Lease Dashboard)         │  │
│  └────────────────────────────────────────┬─────────────────────────────────────────┘  │
│                                           │                                            │
│  ┌────────────────────────────────────────▼─────────────────────────────────────────┐  │
│  │                               Central State Engine                               │  │
│  │      (Trust Matrix Approvals, Ephemeral TTL Engine, Lease Lifecycle Manager)     │  │
│  └───────┬───────────────────────────────┬───────────────────────────────┬──────────┘  │
└──────────┼───────────────────────────────┼───────────────────────────────┼─────────────┘
           │                               │                               │
           ▼                               ▼                               ▼
┌──────────────────────┐        ┌──────────────────────┐        ┌──────────────────────┐
│  RE-USED ENGINE 1    │        │  RE-USED ENGINE 2    │        │  RE-USED ENGINE 3    │
│  Open Policy Agent   │        │       Batfish        │        │       Aerleon        │
│     (OPA / Rego)     │        │  (Path Simulation &  │        │  (Multi-Vendor Rule  │
│  Policy-as-Code &    │        │   Shadowing Check)   │        │     Compiler)        │
│  Compliance Checks   │        │                      │        │                      │
└──────────────────────┘        └──────────────────────┘        └──────────────────────┘
           │                               │                               │
           └───────────────────────────────┼───────────────────────────────┘
                                           │
                                           ▼ (Event Stream: Kafka / NATS)
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              VENDOR CONNECTORS & AUDIT LOOP                            │
│  ┌────────────────────┐    ┌────────────────────┐    ┌──────────────────────────────┐  │
│  │   NSX-T Connector  │    │Check Point Connector│    │ AWS / Azure / GCP Connector  │  │
│  └─────────┬──────────┘    └─────────┬──────────┘    └──────────────┬───────────────┘  │
└────────────┼─────────────────────────┼──────────────────────────────┼──────────────────┘
             │                         │                              │
             ▼                         ▼                              ▼
┌──────────────────────┐    ┌──────────────────────┐    ┌──────────────────────────────┐
│ NSX-T Policy API     │    │ Check Point REST API │    │ Cloud Security Groups / FW   │
└──────────────────────┘    └──────────────────────┘    └──────────────────────────────┘
```

![Trust Matrix Distance and Automated Approval Routing Engine](assets/trust_matrix_approval_routing.jpg)

---

## 2. Re-Used Off-the-Shelf Components vs. Custom Built Components

| Architectural Layer | Component Choice | Type | Function / Responsibility |
| :--- | :--- | :--- | :--- |
| **Rule Compiler & Optimizer** | [**Aerleon**](https://github.com/aerleon/aerleon) | Re-Used (OS) | Translates abstract YAML policy definitions into native syntax for Cisco, Palo Alto, Juniper, IPTables, AWS, and GCP. Handles CIDR aggregation. |
| **Policy & Guardrail Engine** | [**Open Policy Agent (OPA)**](https://www.openpolicyagent.org/) | Re-Used (OS) | Evaluates access requests against compliance rules (Rego language), e.g. "Sandbox cannot talk to PCI-DSS". |
| **Pre-Flight Path & Shadow Check**| [**Batfish**](https://github.com/batfish/batfish) | Re-Used (OS) | Parses routing graphs and firewall configs to verify path reachability and ensure requested rules aren't already shadowed. |
| **Cloud Drift & Rogue Workloads** | [**Cloud Custodian**](https://cloudcustodian.io/) | Re-Used (OS) | Scans cloud subscriptions (AWS/Azure/GCP) for un-cataloged workloads and automated tag-based quarantine. |
| **Microsegmentation (Kernel)** | [**Cilium & Hubble**](https://cilium.io/) | Re-Used (OS) | Enforces eBPF pod/host microsegmentation and provides real-time IPFIX/flow logs. |
| **Telemetry & Flow Data Lake** | **ClickHouse** or **Grafana Loki** | Re-Used (OS) | Ingests VPC Flow Logs and IPFIX stream to track active vs. dormant firewall rules. |
| **GitOps Audit Trail** | **Git / Gitea** | Re-Used (OS) | Stores desired state YAML files with cryptographic commit hashes for full line-of-sight audit. |
| --- | --- | --- | --- |
| **Marketplace UI & Self-Service** | **Custom Web App** | **Need to Build** | Developer portal for browsing published AP services, requesting connectivity, and tracking SLA approvals. |
| **Central State & Lease Manager**| **Custom Go/Python Service** | **Need to Build** | Core engine managing AP Code ownership, TTL lease timers, Trust Matrix approvals, and SLA escalation logic. |
| **Routing Topology Graph** | **Custom Graph Engine (`routing.json`)** | **Need to Build** | Maps source/destination AP environments to target enforcement points across multi-hop transit paths. |
| **Connector Adapters** | **Custom Lightweight Workers** | **Need to Build** | Event listeners subscribing to Kafka/NATS, invoking Aerleon + vendor REST APIs, and running background reconciliation loops. |
| **Synthetic Canary Prober** | **Custom Go Prober Daemon** | **Need to Build** | Probes target IP:ports post-deployment to verify rules pass traffic, outputting confirmed execution reports. |

---

## 3. Detailed Breakdown: What Needs to be Built

### Component 1: Central State & Lease Lifecycle Engine
* **Language/Stack:** Go or Python (FastAPI) + PostgreSQL.

![Zero-Trust Ephemeral Lease Lifecycle State Machine](assets/lease_lifecycle_state_machine.jpg)

* **Responsibilities:**
  1. Maintain database of AP Codes, Owners (Primary & Delegated), and Services.
  2. Implement state machine for connectivity requests (`REQUESTED` -> `APPROVED` -> `ACTIVE` -> `EXPIRED` -> `DECOMMISSIONED`).
  3. Manage TTL lease timers (sending 30-day renewal warnings and executing auto-revocation).
  4. Evaluate Trust Matrix distances (Auto-approve intra-AP, prompt Provider AP for cross-department).

### Component 2: Routing Topology Graph (`routing.json` Traversal)

![Two-Tier Path Solver and Targeted Enforcer Selection](assets/two_tier_routing_solver.jpg)

* **Responsibilities:**
  1. Store network zone adjacencies and enforcement points.
  2. Given `Source: AWS-Prod (10.2.1.0/24)` and `Destination: Azure-Prod (172.16.5.0/24)`, calculate required enforcement points: `[AWS-FW-West, Checkpoint-Core]`.
  3. Format the required target inputs for **Batfish** (pre-flight check) and **Aerleon** (rule compilation).

### Component 3: Specialized Connector Adapters (The Vendor Glue)
* **Responsibilities:**
  1. Small event workers running alongside vendor APIs (Check Point, NSX-T, Azure NSG, AWS SG).
  2. Receive desired state payload -> Invoke **Aerleon** to compile vendor syntax -> Execute vendor REST API.
  3. Periodically fetch live firewall rules -> Hash compare with desired state -> Emit `DriftDetected` event if out of sync.

### Component 4: Canary Prober & Self-Service Diagnostic Debugger
* **Responsibilities:**
  1. Synthetic TCP/UDP probe runner deployed in key cloud subnets.
  2. Executes on-demand "Test My Connection" checks for app owners, verifying path status at each hop.

---

## 4. 🛍️ Modern Developer-Focused Marketplace Workflows

A central requirement of the platform is that **developers never interact with raw IP addresses, subnet masks, or hardware parameters**. All workflows are application-centric and integrated natively into **Spotify Backstage ("Developer Portal Marketplace")**:

1. **Application-to-Application Intent:**
   * Developers select Source Application (`AP_BILLING_SERVICE`) $\rightarrow$ Target Service (`AP_PAYMENT_GATEWAY`) $\rightarrow$ Contract (`HTTPS / 443`).
   * The platform automatically resolves underlying VPC subnets, Dell SONiC leaf ports, and cloud endpoints from NetBox / Service Catalog.
2. **Ephemeral TTL Leases (Self-Decommissioning Rules):**
   * Every non-production connection is granted as a time-bounded lease (e.g. 24h, 14 days, 90 days).
   * 30 days and 7 days before expiration, Backstage notifies the consumer with a 1-click extension button.
   * If unrenewed, the rule is automatically pruned across all 8 vendors, permanently eliminating firewall rule bloat.
3. **Self-Service Pre-Flight & Canary Diagnostics:**
   * Developers can run a live dry-run simulation before submitting a request.
   * Once provisioned, a synthetic canary prober verifies end-to-end connectivity and visualizes the hop-by-hop path directly inside Backstage.

---

## 5. ⏪ GitOps Event Sourcing, Time-Travel & Replay Engine

Every state transition (lease creation, modification, expiration, pre-flight test result, and device deployment) is treated as an **immutable, append-only event** in a GitOps ledger:

![GitOps Time-Travel Event Sourcing and Surgical Granular Rollback](assets/gitops_time_travel_event_sourcing.jpg)

```mermaid
%%{init: {'theme': 'base', 'themeVariables': { 'primaryColor': '#1e293b', 'primaryTextColor': '#f8fafc', 'primaryBorderColor': '#3b82f6', 'lineColor': '#60a5fa', 'secondaryColor': '#0f172a'}}}%%
flowchart LR
    subgraph GITOPS_STREAM ["📜 Immutable Event Stream (Git / NATS JetStream)"]
        E1["Event #101<br/><b>LEASE_REQUESTED</b><br/>AP_BILLING -> AP_PAYMENT<br/><i>Commit: a8f91c</i>"]
        E2["Event #102<br/><b>BATFISH_PASSED</b><br/>0 Shadowed / 0 Leaks<br/><i>Commit: b12c44</i>"]
        E3["Event #103<br/><b>DEPLOYED_FLEET</b><br/>SONiC + NSX-T Applied<br/><i>Commit: c34d55</i>"]
        E1 --> E2 --> E3
    end

    subgraph REPLAY_ENGINE ["⚙️ Time-Travel & Replay Engine"]
        SNAPSHOT["🧮 Point-in-Time State Reconstructor"]
        AUDIT["🕵️ Forensic Compliance Audit"]
        ROLLBACK["⏪ Instant 1-Click Rollback"]
        DISASTER["🌋 Disaster Recovery Rehydration"]
    end

    GITOPS_STREAM ==> SNAPSHOT
    SNAPSHOT --> AUDIT & ROLLBACK & DISASTER

    classDef default fill:#1e293b,stroke:#3b82f6,stroke-width:2px,color:#f8fafc;
```

### Key Event Replay Capabilities:
* **Forensic Time-Travel Audits (SOC-2 / PCI-DSS):**
  Query the exact rulebase and routing state on any Dell switch or cloud firewall at any historical microsecond:
  `dfwctl replay --timestamp "2026-08-23T02:15:00Z" --target "dell-leaf-01"`
* **Disaster Recovery Rehydration:**
  If an entire datacenter or cloud region is wiped, the orchestrator replays the GitOps event stream to recompile and reprogram all multi-vendor firewalls from scratch in parallel.
* **Surgical Granular Reversion (Cherry-Pick Rollback):**
  Ability to revoke or decommission a specific access lease created weeks or months ago *without* affecting subsequent changes. The engine removes the target lease entity, Aerleon re-optimizes the remaining active rules, and Batfish verifies zero collateral damage to newer flows before atomic reconciliation.
* **Guaranteed Atomic Rollback & Full Rewind:**
  Rolling back an entire deployment is as simple as reverting to the previous Git commit hash; the reconciler automatically aligns live state with zero guesswork.

![Living Documentation and Automated Compliance Binder Generation](assets/automated_compliance_binder_generation.jpg)

---

## 6. Why This Architecture Wins

1. **80% Less Code to Write:** You don't write rule compilers for Palo Alto or Check Point (Aerleon handles that). You don't write policy engines (OPA handles that). You don't write path reachability solvers (Batfish handles that).
2. **Zero Vendor Lock-In:** Vendor connectors are isolated plug-ins. If you switch from Check Point to Fortinet or Cisco to Dell Enterprise SONiC, you only update the Aerleon target output and connector script.
3. **Developer-First Speed with Enterprise Control:** Developers get 1-click self-service in Backstage ("Developer Portal Marketplace"), while SecOps gets cryptographic GitOps event replay and automated TTL pruning.
4. **Enterprise Resilience:** Battle-tested open-source components carry years of production hardening across thousands of companies.
