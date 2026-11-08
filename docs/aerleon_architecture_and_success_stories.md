# Aerleon & Batfish: Multi-Vendor Firewall-as-Code & Digital Twin Validation

This document details the architectural foundation, origins, enterprise case studies, and synergy between **Aerleon** (Firewall Intent Compiler) and **Batfish** (Pre-Flight Digital Twin & Network Validation Engine), including industry analysis from **Packet Pushers** on the **Invariant** architecture.

---

## 1. 📖 Aerleon: Origins & Technical Evolution

### The Capirca Foundation (Google, 2012)
In 2012, Google open-sourced **Capirca**, their internal system designed to manage firewall policies across planetary-scale edge and datacenter networks. Capirca solved a fundamental enterprise problem: **how to maintain a single source of truth for network security policies across a multi-vendor fleet (Cisco, Juniper, Arista, iptables) without manual CLI edits.**

However, over a decade of operation, several limitations emerged:
* **Custom DSL:** Used a bespoke domain-specific language (`.pol`, `.net`, `.svc`) that lacked IDE tooling, JSONSchema validation, and standard linting.
* **Monolithic Architecture:** Adding support for new vendors (e.g. Fortinet, cloud firewalls) required hard-forking the core repository.
* **Legacy Tooling:** Built on legacy Python 2/3 packaging without modern typing, asynchronous APIs, or structured object models.

### The Birth of Aerleon
Created by Rob Ankeny (former Capirca lead maintainer) and community contributors, **Aerleon** is the modern successor to Capirca:
* **First-Class YAML & JSON:** Supports standard YAML definitions alongside legacy Capirca formats, enabling native CI/CD and Backstage integration.
* **Plugin-Based Generator Ecosystem:** Third-party firewall platform generators can be packaged and loaded as standalone plugins.
* **High-Performance In-Memory API:** Exposes typed Python data structures (`Policy`, `Term`, `AddressBook`) for seamless embedding into orchestrators and microservices.
* **Multi-Platform Support (15+ Targets):** VMware NSX-T, Check Point, Cisco IOS/XR/NX-OS, Juniper SRX/JUNOS, Palo Alto Networks (PAN-OS), AWS Network Firewall & Security Groups, Azure Firewall & NSGs, Google Cloud Armor, iptables/nftables, and Linux eBPF.

![Aerleon Multi-Vendor Universal ACL Translation Pipeline](assets/aerleon_multivendor_translation_pipeline.jpg)

---

## 2. 🦇 Batfish: The Pre-Flight Network Digital Twin

### What is Batfish?
**Batfish** is an open-source network configuration analysis and verification engine developed by network researchers from Microsoft, UCLA, and Intentionet (acquired by Amazon AWS). 

Instead of sending active ping/traceroute probes into a live network, Batfish creates an **exact mathematical model (Digital Twin)** of your network purely by parsing device configurations, routing protocols (BGP, OSPF, ISIS), static routes, and firewall/NAT access rules.

![Batfish Mathematical Digital Twin and Pre-Flight Network Validation Engine](assets/batfish_digital_twin_simulation.jpg)

```mermaid
%%{init: {'theme': 'base', 'themeVariables': { 'primaryColor': '#1e293b', 'primaryTextColor': '#f8fafc', 'primaryBorderColor': '#3b82f6', 'lineColor': '#60a5fa', 'secondaryColor': '#0f172a'}}}%%
flowchart LR
    subgraph INPUTS ["1. Ingestion"]
        CONFIGS["📁 Device Configs<br/>(Cisco, Palo Alto, Check Point, AWS)"]
        TOPOLOGY["🗺️ Routing Topology<br/>& Layer 3 Adjacencies"]
    end

    subgraph BATFISH_CORE ["2. Batfish In-Memory Engine"]
        PARSER["🔍 Multi-Vendor Parser<br/>(AST Conversion)"]
        CONTROL_PLANE["🧮 Control Plane Simulation<br/>(BGP, OSPF, Route Tables)"]
        DATAPLANE["⚡ Data Plane Graph Synthesis<br/>(FIBs, ACLs, NAT Tables)"]
        VERIFIER["🛡️ Formal Verification Engine<br/>(Datalog & Z3 SMT Solver)"]
        PARSER --> CONTROL_PLANE --> DATAPLANE --> VERIFIER
    end

    subgraph QUERIES ["3. Pre-Flight Answers (< 500ms)"]
        Q1["✅ End-to-End Path Reachability"]
        Q2["🚫 ACL Shadowing & Dead Rule Detection"]
        Q3["🔍 Differential Blast Radius & Leaks"]
        Q4["⚖️ Multi-Vendor Equivalence Checks"]
    end

    INPUTS --> BATFISH_CORE
    VERIFIER --> QUERIES

    classDef default fill:#1e293b,stroke:#3b82f6,stroke-width:2px,color:#f8fafc;
```

### Core Batfish Capabilities for Firewall Management:
1. **End-to-End Reachability Analysis (`bf.q.reachability`):**
   * Computes all possible flow headers (source IP, dest IP, port, protocol) that can traverse the network from Source to Destination.
   * Proves mathematically whether traffic is permitted or dropped, showing the exact hop-by-hop path and matching rule at each hop.
2. **Filter Line Reachability & Shadowing (`bf.q.filterLineReachability`):**
   * Analyzes access-lists and identifies rules that are **unreachable / shadowed** by previous broader rules, or rules that match zero possible packets.
3. **Differential Reachability (Blast Radius Testing):**
   * Compares the **Current Live Network** against the **Proposed Configuration Change Snapshot**.
   * Identifies all newly allowed or newly blocked flows, guaranteeing no unintended routes or ports are exposed.
4. **Vendor-Independent Formal Semantics:**
   * Normalizes vendor idiosyncrasies (e.g., how Cisco IOS vs. Juniper SRX vs. Check Point evaluates stateful TCP flags or NAT order of operations).

---

## 3. 🤝 The Synergy: Aerleon + Batfish (The "Invariant" Pattern)

Aerleon and Batfish solve complementary halves of the network automation lifecycle:

| Capability | **Aerleon** | **Batfish** |
| :--- | :--- | :--- |
| **Role** | **Intent Compiler (Generator)** | **Verification Engine (Digital Twin)** |
| **Input** | Agnostic Policy YAML + Object Books | Raw Network Configs + Routing Tables |
| **Output** | Vendor-specific Syntax (CLI, JSON, Scripts) | Formal Proofs, Path Traces, Shadowing Reports |
| **Execution Point** | Pre-Deployment (Build Phase) | Pre-Deployment (Test / CI Phase) |
| **Analogy** | **The Compiler (gcc / tsc)** | **The Linter & Static Analyzer (eslint / Coverity)** |

```mermaid
%%{init: {'theme': 'base', 'themeVariables': { 'primaryColor': '#1e293b', 'primaryTextColor': '#f8fafc', 'primaryBorderColor': '#3b82f6', 'lineColor': '#60a5fa', 'secondaryColor': '#0f172a'}}}%%
sequenceDiagram
    autonumber
    actor Dev as Application Owner (Backstage/Developer Portal Marketplace)
    participant Core as Connectivity Orchestrator
    participant Aerleon as Aerleon Compiler
    participant Batfish as Batfish Digital Twin
    participant FW as Target Enforcement Fleet (8 Vendors)

    Dev->>Core: Request Connection: AP_BILLING -> AP_PAYMENT (HTTPS/443)
    Core->>Aerleon: Compile Policy YAML into Target Vendor Dialects
    Aerleon->>Core: Generated Candidate Configs (NSX-T, AWS, Azure, Palo Alto, Cisco)
    
    rect rgb(30, 58, 138)
        Note over Core,Batfish: Pre-Flight Verification Phase (Digital Twin)
        Core->>Batfish: Load Base Snapshot + Candidate Configs
        Batfish->>Batfish: Simulate Routing Tables, ACLs, and NAT
        Batfish-->>Core: Check 1: Target Path Reachable? -> YES<br/>Check 2: Any Shadowed Rules? -> NONE<br/>Check 3: Any Unauthorized Route Leaks? -> NONE
    end

    alt Verification Passed
        Core->>FW: Apply Candidate Configs to Live Fleet
        FW-->>Core: State Applied (200 OK)
        Core-->>Dev: Connection Active (SLA < 30s)
    else Verification Failed (e.g. Shadowed or Blocked by Transit Router)
        Core-->>Dev: Blocked with Path Diagnostic Report (Exact Hop Identified)
    end
```

---

## 4. 🎙️ Industry Analysis: Packet Pushers Startup Radar on Invariant

**Reference:** [Packet Pushers - Startup Radar: Invariant Combines Batfish, Aerleon To Model And Test Network Changes](https://packetpushers.net/blog/startup-radar-invariant-combines-batfish-aerleon-to-model-and-test-network-changes/) *(by Drew Conry-Murray)*

### The "Solver Mode" Philosophy
Invariant (founded by Aerleon creator **Robert Ankeny** and **Jason Benterou**) pioneered the commercial combination of Batfish and Aerleon. In their interview with Packet Pushers, they articulated the foundational principle behind Intent-Based Connectivity:

> *“The model for Invariant is you **first state what you want the behavior to be**, and then we **move into solver mode to change all the ACLs along the way**, and then we give the user a code change to get the traffic through.”*  
> — *Jason Benterou, Invariant CEO*

### Packet Pushers Hurdle Analysis & How Our Platform Addresses Them

Drew Conry-Murray identified two primary hurdles facing commercial network modeling platforms:

1. **The Data Privacy / Cloud Security Hurdle:**  
   * *Packet Pushers Observation:* Many enterprises are sensitive about uploading proprietary routing configurations and firewall rulebases to an external multi-tenant cloud SaaS.
   * *Our Architectural Solution:* **100% Private, On-Premise / Internal Cloud Deployment.** By hosting Aerleon and Batfish as private microservices integrated directly into **Backstage ("Developer Portal Marketplace")**, our network configs and security policies **never leave our private enterprise boundaries**.
2. **The Model vs. Actual State Alignment Hurdle:**  
   * *Packet Pushers Observation:* Maintaining an accurate digital twin requires continuous synchronization with live device state to avoid configuration drift.
   * *Our Architectural Solution:* **Closed-Loop Reconciliation with gNMIc / Ansible & SuzieQ.** Live telemetry and automated audits immediately flag out-of-band switch modifications, triggering automatic snapshot refreshes in Batfish.

---

## 5. 🏢 Enterprise Success Stories & Industry Case Studies

![Aerleon Multi-Vendor Scale and Performance Benchmarks](assets/aerleon_scale_and_benchmarks.jpg)

### 🌟 1. Google (Global Backbone & Datacenter Fabrics)
* **Scale:** Hundreds of datacenters, thousands of edge POPs.
* **Application:** Google operates the Capirca/Aerleon model to enforce Zero-Trust access boundaries across Jupiter (datacenter) and B4 (inter-datacenter WAN) networks. Security policies are treated as code in monolithic Git repositories, continuously compiled into vendor-native ACLs during automated push cycles.

### 🌟 2. eBay & Major Financial Institutions
* **Challenge:** Large-scale hybrid estates with legacy Check Point/Cisco perimeter firewalls alongside modern VMware NSX-T and Kubernetes clusters.
* **Solution:** Used vendor-agnostic abstraction (Aerleon) to allow security teams to define compliance baselines once (e.g., "All PCI environments must drop cleartext HTTP"). Batfish runs in Jenkins/GitLab CI pipelines to verify that every firewall push conforms to PCI-DSS boundaries before production deployment.

### 🌟 3. Invariant (Commercial Aerleon + Batfish Platform)
* **Company:** Founded by the creators of Aerleon and Batfish.
* **Impact:** Proves the viability of combining multi-vendor compilation with formal digital twin verification to reduce network outage risks from manual firewall changes down to zero.

---

## 6. 🎯 Integration with the Distributed Firewall Marketplace

In this repository's architectural blueprint:
1. **Backstage ("Developer Portal Marketplace") Portal:** Developers submit connection requests using high-level AP codes.
2. **Aerleon Engine:** Aggregates CIDRs, optimizes port ranges, and emits tailored configurations for all 8 target enforcement points.
3. **Topology Graph Solver:** Ensures rules are installed only on traversed hardware.
4. **Batfish Verifier:** Validates reachability and shadow-free policy compilation before state is committed to live devices.
5. **Declarative Reconciler:** Deploys verified diffs to Dell Enterprise SONiC, NSX-T, AWS, Azure, and Cisco with atomic rollback capabilities.
