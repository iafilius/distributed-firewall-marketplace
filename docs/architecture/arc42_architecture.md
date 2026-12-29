# Distributed Firewall Marketplace — Software Architecture Document (arc42)

- **Architecture Tier:** Tier L (Enterprise ARB, Multi-Team Platform & Vendor-Neutral Handover)
- **Structural Pillars:** arc42 + C4 (L1–L3) + MADR 4.0 + ArchiMate 3.2 Open Exchange XML
- **Status:** Accepted Baseline (`2026-12-29`)
- **Audience:** Architecture Review Board (ARB), Security Architecture, Network & Platform Engineering, Compliance Auditors, and Application Squads

---

## Framework Crosswalk Table

Rather than fragmenting stakeholders across disconnected templates, this document anchors on **arc42 + C4 + MADR 4.0 + ArchiMate 3.2** and weaves complementary architectural lenses cleanly into each section:

| Framework / Standard | Role in This Architecture Suite | Primary Location(s) |
| :--- | :--- | :--- |
| **arc42 (12 Sections)** | Master structural spine organizing goals, constraints, building blocks, runtime flows, deployment, quality, and risks. | This document (`Sections 1–12`) |
| **C4 Model (L1–L3)** | Hierarchical pure-vector structural diagrams (System Context, Containers, Core Components). | `Section 3`, `Section 5`, [diagrams/c4/](diagrams/c4/c4_l1_system_context.svg) |
| **DDD (Bounded Contexts & ACL)** | Domain boundaries, Ubiquitous Language, and Anti-Corruption Layer isolating leases from vendor wire schemas. | `Section 5.3`, `Section 12`, [ddd_bounded_contexts.svg](diagrams/c4/ddd_bounded_contexts.svg) |
| **ArchiMate 3.2 (Open Exchange XML)** | Vendor-neutral enterprise impact-analysis graph (Business, Application, Technology, Implementation) with 5 maintenance properties per core element. | `Section 7.3`, [distributed_firewall_marketplace.archimate.xml](archimate/distributed_firewall_marketplace.archimate.xml), [ArchiMate Views](archimate/README.md) |
| **MADR 4.0 (+ Re-Check Triggers)** | Immutable architectural decisions with rejected options and measurable invalidation triggers. | `Section 9`, [ADR Catalog](adr/README.md) |
| **Kruchten 4+1 Views** | Explicit view traceability across Logical, Process, Development, Physical, and Scenarios viewpoints. | `Section 8.6` |
| **ISO/IEC 25010** | Quality tree and measurable quality scenarios (Performance, Security, Maintainability, Portability, Reliability, Auditability). | `Section 1.2`, `Section 10` |
| **STRIDE & NIST SSDF** | Threat-to-control matrix, PoC security findings, and Sensitive Output Sink redaction map. | [State Transitions and Threats](state_transitions_and_threats.md) |
| **TOGAF ADM Alignment** | Architecture Vision, Business/Data/Application/Technology Architecture, and 4-Gate Migration Governance. | `Section 4.3`, `Section 4.4`, [ArchiMate Technology & Roadmap View](archimate/views/view_03_technology_and_roadmap.svg) |
| **OpenSpec & Executable Contracts** | Behavioral capability specs (12 specs), JSON Schema contracts (7 schemas), OPA Rego test suite, and CI drift gates. | [openspec/specs/](../../openspec/specs/configuration-management/spec.md), [specs/schemas/](../../specs/schemas/policies.schema.json), [verify_architecture_drift.py](../../scripts/verify_architecture_drift.py) |

---

## 1. Introduction and Goals

### 1.1 Requirements Overview

The **Distributed Firewall Marketplace** replaces manual, ticket-driven IP-to-IP firewall provisioning with a **Productized Service Marketplace** backed by a decoupled, multi-vendor Policy-as-Code control plane. Service owners publish application endpoints as discoverable products; consumer squads subscribe in one click through any Internal Developer Portal (such as Backstage or ServiceNow) or CLI (`dfwctl`); security guardrails execute in `< 1ms` via in-process OPA WebAssembly; and firewall rules across **8 heterogeneous enforcement platforms** and **3 pluggable enforcement drivers** are 100% auto-synthesized derived artifacts.

Functional requirements are codified as 12 executable behavioral specifications under `openspec/specs/`:

1. **[human-business-interaction](../../openspec/specs/human-business-interaction/spec.md):** Sub-millisecond OPA Wasm client pre-validation, dual portal/ITSM intake, and two-sided service-owner consent.
2. **[data-management-ssot](../../openspec/specs/data-management-ssot/spec.md):** Authoritative Nautobot IPAM, dynamic workload tagging (`nsxt_tag`, 4D RAEL labels), and multi-cloud routing topology graphs.
3. **[configuration-management](../../openspec/specs/configuration-management/spec.md):** Declarative multi-vendor Aerleon intent compilation, CIDR/port deduplication, GitOps reconciliation, surgical rollbacks, and Check Point -> NSX-T migration pipelines.
4. **[verification-testing](../../openspec/specs/verification-testing/spec.md):** Offline Batfish Abstract Syntax Tree (AST) digital twin reachability proofs, shadow-rule rejection, and Day-2 incident triaging.
5. **[network-firewall-infrastructure](../../openspec/specs/network-firewall-infrastructure/spec.md):** Zero-waste hypervisor scoping (`Applied To` in NSX-T DFW reducing ESXi kernel slots by `> 99%`), sub-5us kernel inspection, cloud SG/NSG/Firewall orchestration, and Kubernetes Cilium eBPF microsegmentation.
6. **[visibility-telemetry](../../openspec/specs/visibility-telemetry/spec.md):** Stateful session lifecycle telemetry, rate-limited drop alarming, closed-loop `"Test My Connection"` diagnostics, 30-day dormant lease auditing, and automated compliance binder generation.
7. **[tools-landscape](../../openspec/specs/tools-landscape/spec.md):** Six-layer NetDevOps tooling taxonomy and multi-dimensional evaluation criteria.
8. **[publication-engine](../../openspec/specs/publication-engine/spec.md):** Single-source multi-target airlock export with fail-closed zero-leak sanitization and generic public watermarks.
9. **[multivendor-firewall-orchestration](../../openspec/specs/multivendor-firewall-orchestration/spec.md):** Two-Tier routing path resolution, 8-target native policy emission, perimeter NAT compilation, and Check Point -> NSX-T reverse migration.
10. **[enforcement-drivers](../../openspec/specs/enforcement-drivers/spec.md):** Pluggable `IEnforcementDriver` contract, Illumio 4D RAEL and NSX-T dynamic `Applied To` compilation, Nautobot hosting-fabric auto-selection, and closed-loop telemetry verification.
11. **[universal-firewall-marketplace-whitepaper](../../openspec/specs/universal-firewall-marketplace-whitepaper/spec.md):** Vendor-neutral 7-tier enterprise architecture specification, headless IDP-agnostic ingestion, and Batfish pre-flight proof requirements.
12. **[architecture-as-code-governance](../../openspec/specs/architecture-as-code-governance/spec.md):** Tier L 5-layer Architecture-as-Code suite, ArchiMate 3.2 traceability graph, Draft 2020-12 JSON Schemas, deterministic status summary, fail-closed A4 PDF handbook, and CI fitness gates.

### 1.2 Quality Goals (ISO/IEC 25010 Top Priorities)

| Priority | Quality Attribute (ISO/IEC 25010) | Concrete Architectural Target |
| :---: | :--- | :--- |
| **1** | **Security (Confidentiality, Integrity, Accountability)** | Zero unauthorized Sandbox->Prod or cleartext `{80,23,21,69}` rules compiled; fail-closed OPA admission (`default allow := false`); 100% rule-to-lease cryptographic audit lineage; cryptographic RBAC required before production break-glass execution. |
| **2** | **Reliability & Operational Safety** | Zero change-induced outages via Batfish pre-flight proof, `test-mode` -> `enforced-mode` staged rollout, `SAFETY_HOLD_ACTIVE_TRAFFIC` pruning circuit breakers, and non-destructive `ROGUE_RULE_ANOMALY` drift detection. |
| **3** | **Performance Efficiency** | `< 1ms` in-process OPA Wasm pre-validation; `< 60s` end-to-end compliant self-service provisioning; `< 5s` dynamic tag membership sync on workload scaling; `> 99%` ESXi kernel rule-slot reduction via targeted `Applied To` scoping. |
| **4** | **Portability & Modifiability** | Single agnostic YAML policy compiles concurrently across 8 vendor targets (`nsxt`, `aws_sg`, `aws_nfw`, `azure_nsg`, `azure_fw`, `checkpoint`, `cisco`, `paloalto`) and dispatches through uniform `IEnforcementDriver` plugins with zero vendor lock-in. |
| **5** | **Maintainability & Auditability** | 100% Architecture-as-Code parity guarded in CI by deterministic status generation, JSON Schema validation, `opa test`, and automated drift/hygiene verification. |

### 1.3 Stakeholders

| Stakeholder Group | Primary Concerns & Expectations | Relevant Views / Artifacts |
| :--- | :--- | :--- |
| **Architecture Review Board (ARB)** | Vendor lock-in avoidance, Two-Layer Support Boundary, risk-adjusted TCO, gated rollout safety, and regulatory defensibility. | [ADR-001](adr/ADR-001-composable-oss-over-monolithic-nspm.md), `Section 4`, [ArchiMate Operating Model](archimate/views/view_01_operating_model.svg) |
| **Application & Platform Squads** | Self-service `< 60s` connectivity without learning firewall syntax or IP addressing; instant `< 1ms` policy feedback; self-service `"Test My Connection"` debugging. | `Section 3`, `Section 6.1`, [ADR-003](adr/ADR-003-in-process-opa-wasm-guardrails.md), [ADR-005](adr/ADR-005-service-product-leases-over-raw-ip-tickets.md) |
| **Security Operations (SecOps / SOC)** | Non-bypassable Zero-Trust Compliance Baseline guardrails, Priority-0 break-glass quarantine, tamper-evident audit logs, and zero "Rule Fear". | [State Transitions and Threats](state_transitions_and_threats.md), [guardrails.rego](../../poc/aerleon_multivendor/policies/guardrails.rego) |
| **Network & Hypervisor Engineering** | Zero TCAM/kernel exhaustion on ESXi, cloud SGs, and perimeter gateways; safe drift reconciliation; deterministic Check Point -> NSX-T migration. | [ADR-002](adr/ADR-002-two-tier-topology-routing-solver.md), [ADR-004](adr/ADR-004-pluggable-enforcement-driver-contract.md), [ADR-006](adr/ADR-006-batfish-digital-twin-and-gitops-reconciliation.md) |
| **Internal Audit & Financial Regulator** | Provable DORA, PCI-DSS 4.0, and NIST SP 800-207 lineage from business consent to live enforcement and automated compliance binders. | `Section 8.4`, [visibility-telemetry spec](../../openspec/specs/visibility-telemetry/spec.md), [Status & Capability Summary](status_and_capability_summary.md) |

---

## 2. Architecture Constraints

### 2.1 Technical Constraints

- **Heterogeneous Multi-Fabric Reality:** Production workloads span VMware ESXi VMs, bare-metal Linux/Windows clusters, Kubernetes clusters, AWS VPCs, Azure VNets, and physical perimeter gateways. No single firewall vendor covers all fabrics natively.
- **Deterministic Offline Builds:** Policy compilation, OPA Rego testing, JSON Schema validation, and Architecture-as-Code verification MUST run deterministically offline in CI without requiring live production WAN access.
- **Zero-Waste Kernel & Cloud Quotas:** VMware NSX-T policies MUST always specify explicit `scope` (`Applied To`) target `NSGroup`s; untraversed firewalls MUST receive `0` rules via Two-Tier Topology Routing.
- **Pure-Vector Print & Documentation Hygiene:** Architecture diagrams MUST be pure-vector SVGs with zero `<foreignObject>` tags; prose MUST avoid `U+2194` arrows and private RFC 1918 lab ranges, using RFC 5737 documentation CIDRs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

### 2.2 Organizational, Regulatory & Support Constraints

- **Regulatory Compliance Baseline:** Architecture MUST satisfy **DORA** (Digital Operational Resilience Act), **PCI-DSS 4.0**, **NIST SP 800-207** (Zero Trust Architecture), and **Financial Regulator** operational resilience and auditability mandates.
- **Enterprise-Neutral Public Airlock:** All Tier L architecture artifacts (`docs/architecture/`, `diagrams/`, `archimate/`, `specs/schemas/`) MUST remain 100% vendor- and enterprise-neutral, guarded by automated fail-closed zero-leak scanners ([ADR-007](adr/ADR-007-multi-target-airlock-publication-sanitization.md)).

### 2.3 Two-Layer Support Boundary

To make production accountability unambiguous across commercial infrastructure and open-source automation, operational ownership is partitioned into two explicit layers (detailed in [ADR-001](adr/ADR-001-composable-oss-over-monolithic-nspm.md)):

| Layer | Covered Components | Primary Support Authority | SLA & Escalation Model |
| :--- | :--- | :--- | :--- |
| **Layer 1: Infrastructure, Cloud & Commercial Enforcement Datapaths** | VMware NSX-T DFW/T0, Check Point R80/R81, Palo Alto PAN-OS, Cisco IOS-XE, AWS SG & Network Firewall, Azure NSG & Azure Firewall, Illumio Core (PCE/VEN), Switch ASICs | Commercial Hardware / Cloud / Security Vendors & Infrastructure Operations | 24x7 Commercial Vendor ProSupport / Enterprise Cloud Support for kernel datapaths, OS bugs, firmware, and control-plane API availability. |
| **Layer 2: Automation Control Plane & Policy-as-Code** | Developer Portal Marketplace plugin, OPA Rego/Wasm policies, Nautobot SSoT, Aerleon compiler & exporters, Batfish verifier, SuzieQ drift engine, `IEnforcementDriver` glue, GitOps CI/CD | Internal Network & Security Platform Engineering + Upstream OSS Communities | Internal Platform Engineering ownership backed by pinned releases, automated CI fitness functions, runbooks, and optional commercial support subscriptions (Nautobot / Batfish / Backstage) if elected at Gate 2. |

---

## 3. Context and Scope

### 3.1 Business Context

The platform mediates between four human/organizational actor groups and the underlying multi-cloud/on-premises enforcement fabric:

- **Application Squads (Consumers & Service Providers)** publish service contracts, subscribe to services via the Developer Portal Marketplace or `dfwctl`, approve two-sided consent handshakes, and self-diagnose flows.
- **Security Operations (SecOps / SOC)** author versioned OPA Rego guardrails, audit drift anomalies (`ROGUE_RULE_ANOMALY`), and trigger Priority-0 break-glass quarantine on compromised workloads.
- **Network & Infrastructure Operations** maintain the Nautobot SSoT topology, execute Gate 2/3 onboarding and legacy Check Point -> NSX-T migrations, and operate Layer 1 hardware/cloud platforms.
- **Compliance Auditors & Financial Regulator** consume cryptographically linked compliance binders tying Git commits, OPA decisions, Batfish proofs, and flow telemetry together.

![C4 Level 1: System Context Diagram](diagrams/c4/c4_l1_system_context.svg)

### 3.2 Technical Context & External Interfaces

| External System / Boundary | Interface Protocol & Format | Direction | Purpose |
| :--- | :--- | :--- | :--- |
| **Developer Portal Marketplace / ServiceNow / `dfwctl`** | REST / GraphQL JSON + embedded `policy.wasm` | Inbound | Self-service lease creation, two-sided consent, `"Test My Connection"` diagnostics, surgical rollback. |
| **Enterprise Identity Provider (OIDC / mTLS)** | Signed JWT / X.509 mTLS Claims | Inbound | Authoritative actor identity, squad ownership binding, and cryptographic `secops-breakglass` role attestation. |
| **Nautobot SSoT / CMDB** | REST / GraphQL JSON | Bidirectional | Authoritative IPAM, `WorkloadContext` tags (`nsxt_tag`, 4D RAEL labels), `FabricType`, and `routing_topology.json` export. |
| **GitOps Repository & CI/CD** | Signed Git Commits, YAML, JSON, Rego | Bidirectional | Immutable desired-state ledger, Batfish pre-flight execution, CI drift gates, and zero-backup DR source. |
| **8 Multi-Vendor Enforcement Platforms** | Vendor REST APIs (NSX-T Policy API, Illumio PCE, AWS/Azure ARM/SDK), `mgmt_cli`, PAN-OS `set`, Cisco IOS ACL, gNMI | Outbound | Targeted policy provisioning, scoped `NSGroup`/RAEL deployment, NAT programming, and Priority-0 quarantine. |
| **Observability & SIEM (SuzieQ / Flow Collectors / Splunk)** | RFC 5424 Syslog, NetFlow/IPFIX, PCE Illumination, VPC Flow Logs, Hubble | Bidirectional | Live flow telemetry (`FlowTelemetryResult`), 30-day dormant lease auditing, drift detection, and WORM audit archives. |

---

## 4. Solution Strategy

### 4.1 Five-Tier Decoupled Control Plane

The architecture separates business intent from vendor-specific syntax across five loosely coupled tiers:

1. **Tier 1 — Consumption & Shift-Left Guardrails:** Headless intake (Developer Portal Marketplace, ServiceNow, Git PR, `dfwctl`) embedding compiled `policy.wasm` (`< 1ms` feedback) backed by authoritative fail-closed server OPA admission ([ADR-003](adr/ADR-003-in-process-opa-wasm-guardrails.md)).
2. **Tier 2 — Authoritative SSoT & Two-Tier Topology Solver:** Nautobot masters IPAM, dynamic tags, and zone adjacencies; `TopologyRouter` resolves Longest Prefix Match zones and computes minimal East-West + North-South enforcer chains ([ADR-002](adr/ADR-002-two-tier-topology-routing-solver.md)).
3. **Tier 3 — Multi-Vendor Compilation & Mathematical Digital Twin:** Agnostic YAML (`FirewallPolicyBundle`) compiles concurrently across 8 vendor targets via Aerleon exporters while Batfish AST simulation mathematically verifies reachability, zero shadowing, and isolation pre-flight ([ADR-006](adr/ADR-006-batfish-digital-twin-and-gitops-reconciliation.md)).
4. **Tier 4 — Pluggable Enforcement & Closed-Loop Day-2 Operations:** `EnforcementManager` auto-selects drivers implementing `IEnforcementDriver` (`IllumioDriver`, `NsxtDfwDriver`, `AerleonPerimeterDriver`), coordinated with `TelemetryEngine`, `SAFETY_HOLD_ACTIVE_TRAFFIC` circuit breakers, and SuzieQ non-destructive drift detection ([ADR-004](adr/ADR-004-pluggable-enforcement-driver-contract.md), [ADR-005](adr/ADR-005-service-product-leases-over-raw-ip-tickets.md)).
5. **Tier 5 — Universal Multi-Vendor Enforcement Fabric:** Native high-performance filtering across hypervisor `vsip` kernels, host WFP/`nftables`, Kubernetes eBPF, cloud VPC/VNet security groups, and perimeter NGFWs.

### 4.2 Qualitative Cost-as-Risk TCO (Year 1 to Year 3)

In accordance with ARB governance standards, multi-year trade-offs are expressed using qualitative **Low (L) / Medium (M) / High (H)** risk-weighted cost profiles rather than speculative currency forecasts (full rationale in [ADR-001](adr/ADR-001-composable-oss-over-monolithic-nspm.md)):

| Risk-Weighted Cost Dimension | Composable OSS Control Plane (Y1 / Y2 / Y3) | Monolithic Commercial NSPM (Y1 / Y2 / Y3) | Custom ITSM Ticket Scripts (Y1 / Y2 / Y3) |
| :--- | :---: | :---: | :---: |
| **Control-Plane License Escalation Risk** | **L / L / L** | **H / H / H** | **L / L / L** |
| **Initial Integration & Onboarding Effort** | **M / L / L** | **M / M / L** | **L / M / H** |
| **Multi-Vendor Lock-In & Migration Cost** | **L / L / L** | **H / H / H** | **H / H / H** |
| **Outage, Shadow-Rule & Zombie-Rule Risk** | **L / L / L** | **M / M / M** | **H / H / H** |
| **Day-2 Upgrade & Maintenance Burden** | **M / M / L** | **M / M / M** | **M / H / H** |
| **Regulatory Audit & Evidence Labor** | **L / L / L** | **M / L / L** | **H / H / H** |

### 4.3 4-Gate Enterprise Adoption Model

Rollout follows four incremental, reversible governance gates aligned with TOGAF ADM Migration Planning:

```text
Gate 0: ARB Approval -> Gate 1: PoC & CI Verification -> Gate 2: Scoped Pilot Go/No-Go -> Gate 3: Production Waves & Legacy Sunset
```

| Gate | Entry / Exit Criteria | Key Deliverables & Verification |
| :--- | :--- | :--- |
| **Gate 0: ARB Approval** | Sign-off on Tier L Architecture-as-Code baseline, Two-Layer Support Boundary, and STRIDE remediation backlog. | Accepted `arc42`, 7 MADR 4.0 ADRs, ArchiMate 3.2 XML, JSON Schemas, and formal ticket for cryptographic break-glass RBAC. |
| **Gate 1: Demo & Fitness Gate** | 100% green execution of runnable PoC scripts (`run_demo.py`, `run_opa_demo.py`, `run_drivers_demo.py`), `opa test`, and CI drift/hygiene checks. | Verified 8-target compilation, `policy.wasm` build, Check Point -> NSX-T reverse bridge, 3 pluggable drivers, and zero-leak audit. |
| **Gate 2: Pilot Go/No-Go** | Hardened OIDC/mTLS break-glass RBAC live; 2–3 pilot squads onboarded in `test-mode` -> `enforced-mode` across 1 ESXi zone + 1 cloud VPC; Batfish `< 30s` and active-flow circuit breakers verified. | Zero P1/P2 change-induced incidents, `< 5%` manual SecOps escalation on compliant leases, live Nautobot SSoT sync operational. |
| **Gate 3: Production Waves & Legacy Sunset** | Wave-by-wave rollout across core/PCI zones; Check Point -> Agnostic YAML -> NSX-T migration waves; retirement of manual IP-to-IP firewall ticket queues. | Automated DORA/PCI compliance binders, `> 95%` telemetry coverage, 30-day zombie lease pruning active across production estate. |

---

## 5. Building Block View

### 5.1 Level 2: Container Architecture

The Level 2 container diagram decomposes the platform into its deployable control-plane services, storage engines, verification runners, and enforcement targets:

![C4 Level 2: Container Architecture](diagrams/c4/c4_l2_containers.svg)

### 5.2 Level 3: Core Orchestrator, Compiler & Pluggable Driver Components

The Level 3 component diagram maps directly to the runnable Python modules in `poc/aerleon_multivendor/src/` and the policy/schema contracts in `poc/aerleon_multivendor/policies/` and `specs/schemas/`:

![C4 Level 3: Core Components Diagram](diagrams/c4/c4_l3_components.svg)

#### Grounded Codebase-to-Component Traceability

| Component / Module | Exact Repository Path | Responsibilities |
| :--- | :--- | :--- |
| **Domain Policy Models** | [models.py](../../poc/aerleon_multivendor/src/models.py) | `NetworkObject`, `ServiceObject`, `PolicyRule`, `NatRule`, `FirewallPolicyBundle`. |
| **OPA Guardrails & Wasm Compiler** | [guardrails.rego](../../poc/aerleon_multivendor/policies/guardrails.rego), [opa_evaluator.py](../../poc/aerleon_multivendor/src/opa_evaluator.py) | 6 hard deny rules (incl. Guardrail 6 break-glass RBAC), 2 allow trust-matrix rules, RBAC-gated `emergency_override`, `evaluate()` (strips untrusted client `auth_context`, fail-closed), `compile_wasm()` -> `policy.wasm`. |
| **Two-Tier Topology Router** | [topology_router.py](../../poc/aerleon_multivendor/src/topology_router.py), [routing_topology.json](../../poc/aerleon_multivendor/data/routing_topology.json) | LPM zone resolution (`resolve_zone_for_ip`), East-West + BFS North-South path chain (`find_enforcement_points_for_path`), per-device bundle filtering. |
| **Multi-Vendor Orchestrator & Migration Bridge** | [migration_bridge.py](../../poc/aerleon_multivendor/src/migration_bridge.py), [checkpoint_importer.py](../../poc/aerleon_multivendor/src/checkpoint_importer.py), [nat_exporter.py](../../poc/aerleon_multivendor/src/nat_exporter.py) | End-to-end YAML ingestion, routing plan emission (`enforcement_routing_plan.json`), 8-target compilation, Check Point/NSX-T NAT compilation, and Check Point -> NSX-T reverse migration. |
| **8 Vendor Compilation Targets** | [nsxt_exporter.py](../../poc/aerleon_multivendor/src/nsxt_exporter.py), [aws_exporter.py](../../poc/aerleon_multivendor/src/aws_exporter.py) (SG + NFW), [azure_exporter.py](../../poc/aerleon_multivendor/src/azure_exporter.py) (NSG + Firewall), [checkpoint_exporter.py](../../poc/aerleon_multivendor/src/checkpoint_exporter.py), [cisco_exporter.py](../../poc/aerleon_multivendor/src/cisco_exporter.py), [paloalto_exporter.py](../../poc/aerleon_multivendor/src/paloalto_exporter.py) | Native syntax emission: NSX-T Policy API JSON, AWS EC2 SG JSON, AWS Network Firewall RuleGroup JSON, Azure NSG JSON, Azure Firewall RuleCollectionGroup JSON, Check Point `mgmt_cli` Bash, Cisco IOS Extended ACL, Palo Alto PAN-OS `set` CLI. |
| **Driver Contract & Manager** | [base.py](../../poc/aerleon_multivendor/src/drivers/base.py), [manager.py](../../poc/aerleon_multivendor/src/drivers/manager.py) | `IEnforcementDriver` ABC, `ServiceSubscriptionLease`, `WorkloadContext`, `FabricType`, `EnforcementMode`, `EnforcementManager` auto-selection and cross-boundary dual dispatch. |
| **3 Pluggable Drivers** | [illumio.py](../../poc/aerleon_multivendor/src/drivers/illumio.py), [nsxt.py](../../poc/aerleon_multivendor/src/drivers/nsxt.py), [aerleon.py](../../poc/aerleon_multivendor/src/drivers/aerleon.py) | `IllumioDriver` (4D RAEL Scoped RuleSet for `BARE_METAL`), `NsxtDfwDriver` (scoped `NSGroup` SecurityPolicy for `ESXI_VM`), `AerleonPerimeterDriver` (`PERIMETER_GATEWAY` & `CLOUD_VPC`). |
| **SSoT Resolver & Telemetry Engine** | [ssot_resolver.py](../../poc/aerleon_multivendor/src/drivers/ssot_resolver.py), [telemetry.py](../../poc/aerleon_multivendor/src/drivers/telemetry.py) | `NautobotSSoTResolver` (`app_id:environment` -> `WorkloadContext`) and `TelemetryEngine` (`diagnose_connection` + `audit_dormant_leases`). |
| **Publication Airlock & Drift Gates** | [publication-engine spec](../../openspec/specs/publication-engine/spec.md), [verify_architecture_drift.py](../../scripts/verify_architecture_drift.py), [generate_status_summary.py](../../scripts/generate_status_summary.py) | 7-target sanitized airlock publication engine (`scripts/export_publications.py` in private source monorepo), Architecture-as-Code drift/hygiene verification, and deterministic capability summary generation. |

### 5.3 DDD Bounded Contexts and Anti-Corruption Layer

The domain is partitioned into six explicit **Domain-Driven Design (DDD) Bounded Contexts** separated by a strict **Anti-Corruption Layer (ACL)** so vendor wire models (Check Point JSON, NSX-T Policy API, Illumio PCE REST, AWS/Azure JSON) never leak into business lease semantics:

![DDD Bounded Contexts and Anti-Corruption Layer](diagrams/c4/ddd_bounded_contexts.svg)

1. **Marketplace & Lease Context:** Owns `ServiceProduct`, `ServiceSubscriptionLease`, two-sided consent, TTL renewals, and `SAFETY_HOLD_ACTIVE_TRAFFIC` lifecycle state.
2. **Policy Governance Context:** Owns `enterprise.firewall.guardrails` Rego rules, `policy.wasm` bundles, Trust Matrix evaluation, and break-glass RBAC verification.
3. **SSoT & Topology Context:** Owns authoritative IPAM, `WorkloadContext` (`FabricType`, tags, 4D RAEL labels), security zones, and the Two-Tier routing graph (`TopologyRouter`).
4. **Compilation & Verification Context:** Owns `FirewallPolicyBundle`, 8 vendor exporters, `CheckPointImporter`, `NatExporter`, and Batfish AST reachability/shadow verification.
5. **Enforcement & Telemetry Context (Anti-Corruption Layer):** Owns `IEnforcementDriver`, `EnforcementManager`, vendor adapters (`IllumioDriver`, `NsxtDfwDriver`, `AerleonPerimeterDriver`), `TelemetryEngine`, and SuzieQ drift reconciliation.
6. **Publication & Assurance Context:** Owns compliance binders, multi-target sanitized airlock exports (`export_publications.py`), JSON Schema contracts (`specs/schemas/`), and CI fitness functions.

---

## 6. Runtime View

### 6.1 End-to-End Lease Request, OPA Wasm Guardrails & Multi-Platform Provisioning

The sequence below traces a compliant multi-cloud or hybrid service subscription from initial form input through `< 1ms` in-browser OPA Wasm validation, authoritative server re-evaluation, Nautobot SSoT resolution, Two-Tier topology path solving, Batfish digital twin verification, and driver provisioning:

![Lease Request, OPA Wasm Validation, and Multi-Platform Provisioning Sequence](diagrams/sequences/seq_lease_request_and_provision.svg)

### 6.2 Day-2 Drift Detection, Dormant Lease Safety Hold & Emergency Break-Glass Quarantine

Day-2 operational loops run continuously after Day-1 provisioning to preserve zero-outage stability and rapid incident containment. Full tabular state-transition invariants are documented in [State Transitions and Threats](state_transitions_and_threats.md).

![Day-2 Drift Detection, Safety Hold, and Emergency Quarantine Sequence](diagrams/sequences/seq_day2_drift_and_quarantine.svg)

### 6.3 Legacy Check Point to VMware NSX-T Migration Flow

Executed end-to-end by [migration_bridge.py](../../poc/aerleon_multivendor/src/migration_bridge.py) (Step 5):

1. `CheckPointImporter.parse()` ingests `checkpoint_sample_rulebase.json` (`show-access-rulebase` format), flattening host/network/group objects and filtering out disabled rules.
2. `export_to_agnostic_yaml()` materializes vendor-neutral Aerleon YAML (`checkpoint_migrated_to_agnostic.yaml`) staged in Git.
3. OPA guardrails flag legacy cleartext/wildcard rules for remediation, and Batfish proves differential reachability equivalence against `nsxt_migrated_from_checkpoint.json` and `nsxt_nat_rules.json`.
4. Rules shadow-deploy onto ESXi hypervisors in `test-mode` with `Applied To` scoping, cut over to `enforced-mode`, and retire from Check Point after 30 days of verified zero hit counts.

---

## 7. Deployment View

### 7.1 Hybrid Multi-Cloud & On-Premises Enforcement Topology

Grounded directly in [routing_topology.json](../../poc/aerleon_multivendor/data/routing_topology.json), the modeled reference topology spans **6 Security Zones** and **8 Enforcement Points** across East-West and North-South tiers (illustrative public documentation ranges use RFC 5737):

| Security Zone | Enforcement Tier(s) | Enforcement Point ID | Target Platform / Vendor | Deployment Footprint |
| :--- | :--- | :--- | :--- | :--- |
| `aws-eu-west-vpc` | `EAST_WEST` + `NORTH_SOUTH` | `aws-nsg-billing`, `aws-network-firewall-eu` | `AWS_SECURITY_GROUP`, `AWS_NETWORK_FIREWALL` | AWS EU Inspection VPC & EC2/EKS ENIs |
| `azure-westeurope-vnet` | `EAST_WEST` + `NORTH_SOUTH` | `azure-nsg-payment`, `azure-firewall-eu` | `AZURE_NSG`, `AZURE_FIREWALL` | Azure West Europe Hub VNet & Subnet/NIC NSGs |
| `frankfurt-private-cloud` | `EAST_WEST` + `NORTH_SOUTH` | `nsxt-dfw-overlay`, `cisco-core-router` | `VMWARE_NSXT`, `CISCO_IOS` | Private Cloud ESXi `vsip` Hypervisor Kernel & WAN Backbone |
| `transit-hub-frankfurt` | `NORTH_SOUTH` | `checkpoint-core-eu`, `cisco-core-router`, `paloalto-us-east`, `aws-network-firewall-eu`, `azure-firewall-eu` | Multi-Vendor Transit Mesh | Central Hub Interconnecting Cloud, On-Prem & DMZ |
| `us-east-datacenter` | `NORTH_SOUTH` | `paloalto-us-east` | `PALO_ALTO` | Legacy Data Center Perimeter NGFW (`vsys1`) |
| `internet-dmz` (`203.0.113.0/24`) | `NORTH_SOUTH` | `checkpoint-core-eu` | `CHECKPOINT` | External Internet DMZ Security Gateway (`mgmt_cli` R80/R81) |

In addition, physical bare-metal clusters (`FabricType.BARE_METAL`) enforce microsegmentation via `IllumioDriver` (PCE REST API -> host VEN programming Windows WFP / Linux `nftables`), and Kubernetes pods (`FabricType.K8S_POD`) target Cilium eBPF policies.

### 7.2 Control Plane Deployment & High Availability

- **Stateless Portal & Orchestrator Services:** Deployed across redundant Kubernetes availability zones behind mTLS ingress; `policy.wasm` executes in-process with zero external runtime dependency for validation.
- **Authoritative State Stores:** Nautobot SSoT (PostgreSQL HA + Redis) and GitOps repository (mirrored with signed commits) serve as dual durable state anchors; full firewall rule state is deterministically rehydratable without proprietary vendor backups.
- **Isolated Verification Runners:** Batfish AST simulation runs inside private, network-isolated CI workers so production routing tables and ACL snapshots never exit the enterprise security perimeter.

### 7.3 ArchiMate 3.2 Enterprise Landscape Viewpoints

The complete vendor-neutral ArchiMate 3.2 Open Exchange XML model ([distributed_firewall_marketplace.archimate.xml](archimate/distributed_firewall_marketplace.archimate.xml)) defines 4 structured XML views and enriches every core element with 5 maintenance properties (`repo_path`, `owner_role`, `adr_refs`, `lifecycle_scope`, `verification_gate`). The three companion pure-vector executive viewpoints documented in [archimate/README.md](archimate/README.md) are embedded below:

#### View 01 — Operating Model & Value Stream

![ArchiMate View 01 — Operating Model and Value Stream](archimate/views/view_01_operating_model.svg)

#### View 02 — Application & Data Landscape

![ArchiMate View 02 — Application Landscape and IEnforcementDriver ACL](archimate/views/view_02_application_landscape.svg)

#### View 03 — Technology Infrastructure & 4-Gate Roadmap

![ArchiMate View 03 — Technology Infrastructure and 4-Gate Roadmap](archimate/views/view_03_technology_and_roadmap.svg)

---

## 8. Cross-Cutting Concepts

### 8.1 Dynamic Identity & Tagging (4D RAEL and NSX-T Security Tags)

Workloads are never addressed in business leases by raw IP addresses. Nautobot SSoT resolves `(app_id, environment)` into `WorkloadContext` carrying:

- **4D RAEL Labels (`role`, `app`, `env`, `loc`)** consumed by `IllumioDriver` to synthesize scoped rulesets (`scopes: [env, loc]`).
- **Dynamic Security Tags (`nsxt_tag`, e.g., `AP-CRM-FRONTEND`)** consumed by `NsxtDfwDriver` to synthesize tag-based `NSGroup` expressions.
- **Fabric & Location Metadata (`FabricType`, `location`)** consumed by `EnforcementManager` to trigger automatic cross-boundary dual dispatch.

### 8.2 In-Process OPA WebAssembly Policy-as-Code

The single Rego package `enterprise.firewall.guardrails` compiles to `policy.wasm` for `< 1ms` in-browser and CLI evaluation while running identically on the authoritative admission backend and in `opa test policies/guardrails_test.rego`. Default decision is strictly fail-closed (`default allow := false`).

### 8.3 Zero-Waste Hypervisor & Multi-Cloud Rule Scoping

Two independent scoping defenses prevent hardware and kernel resource exhaustion:

1. **Macro Path Scoping (`TopologyRouter`):** Only firewalls on the solved East-West / North-South packet path receive compiled rules (`0` rules on untraversed devices).
2. **Micro Hypervisor Scoping (`NsxtDfwDriver`):** Every NSX-T `SecurityPolicy` pins `"scope": ["/infra/domains/default/groups/<provider_nsgroup_id>"]` (`Applied To`) instead of global `DFW`, cutting ESXi kernel rule slots by `> 99%`.

### 8.4 Closed-Loop Telemetry & Automated Compliance Binders

Every rule carries `lease_id` provenance metadata. `TelemetryEngine` queries live packet/byte counters and latency across all enforcing drivers to deliver `"Test My Connection"` diagnostics, 30-day dormant pruning (`audit_dormant_leases`), `SAFETY_HOLD_ACTIVE_TRAFFIC` protection, and one-click DORA / PCI-DSS 4.0 / NIST SP 800-207 audit binders.

### 8.5 Executable Contracts & Architecture Fitness Functions

Architecture-to-code parity is enforced continuously in CI—never by manual inspection alone:

- **7 JSON Schema Contracts:** [networks.schema.json](../../specs/schemas/networks.schema.json), [services.schema.json](../../specs/schemas/services.schema.json), [policies.schema.json](../../specs/schemas/policies.schema.json), [nat_policies.schema.json](../../specs/schemas/nat_policies.schema.json), [routing_topology.schema.json](../../specs/schemas/routing_topology.schema.json), [opa_request_input.schema.json](../../specs/schemas/opa_request_input.schema.json), and [enforcement_routing_plan.schema.json](../../specs/schemas/enforcement_routing_plan.schema.json).
- **OPA Rego Test Suite:** [guardrails_test.rego](../../policies/guardrails_test.rego) verifying all 6 hard deny guardrails (including Guardrail 6 break-glass RBAC enforcement), 2 allow paths, and boundary cases.
- **Automated Drift & Hygiene Verifier:** [verify_architecture_drift.py](../../scripts/verify_architecture_drift.py) asserting live code counts, MADR 4.0 + triggers, pure-vector SVGs, ArchiMate 3.2 XML namespace/reference purity, relative links, RFC 5737 hygiene, and zero corporate leaks.
- **Deterministic Capability Summary:** [generate_status_summary.py](../../scripts/generate_status_summary.py) generating timestamp-free [status_and_capability_summary.md](status_and_capability_summary.md) checked via `--check` in CI.

### 8.6 Kruchten 4+1 View Mapping

| Kruchten 4+1 View | Primary Artifacts in This Repository |
| :--- | :--- |
| **Logical View** | `Section 5.3` (DDD Bounded Contexts & ACL), [models.py](../../poc/aerleon_multivendor/src/models.py), [base.py](../../poc/aerleon_multivendor/src/drivers/base.py), [specs/schemas/](../../specs/schemas/policies.schema.json) |
| **Process View** | `Section 6`, [seq_lease_request_and_provision.svg](diagrams/sequences/seq_lease_request_and_provision.svg), [seq_day2_drift_and_quarantine.svg](diagrams/sequences/seq_day2_drift_and_quarantine.svg), [State Transitions and Threats](state_transitions_and_threats.md) |
| **Development View** | `Section 5.2`, [c4_l3_components.svg](diagrams/c4/c4_l3_components.svg), `poc/aerleon_multivendor/src/`, `scripts/`, `openspec/specs/` |
| **Physical View** | `Section 7`, [c4_l2_containers.svg](diagrams/c4/c4_l2_containers.svg), [routing_topology.json](../../poc/aerleon_multivendor/data/routing_topology.json), [view_03_technology_and_roadmap.svg](archimate/views/view_03_technology_and_roadmap.svg) |
| **+1 Scenarios View** | `Section 10` (ISO/IEC 25010 Quality Scenarios), `run_opa_demo.py` (6 governance scenarios), `run_drivers_demo.py` (6 enforcement & Day-2 scenarios) |

---

## 9. Architecture Decisions

All strategic and structural decisions are documented in MADR 4.0 format with rejected options and measurable Re-Check / Invalidation Triggers in the [ADR Catalog](adr/README.md):

| ADR | Decision Summary | Status | Primary Re-Check / Invalidation Trigger |
| :--- | :--- | :---: | :--- |
| [ADR-001](adr/ADR-001-composable-oss-over-monolithic-nspm.md) | Composable OSS control plane + pluggable commercial drivers over monolithic NSPM | Accepted | Layer 2 maintenance `> 30%` sprint capacity for 2 quarters OR commercial NSPM achieves full open-GitOps/Wasm parity |
| [ADR-002](adr/ADR-002-two-tier-topology-routing-solver.md) | Two-Tier Topology Routing Solver (`TopologyRouter`) for zero-waste rule placement | Accepted | Active-active ECMP multi-path transit diverges from single-path BFS OR compile latency `> 5s` at 50k rules |
| [ADR-003](adr/ADR-003-in-process-opa-wasm-guardrails.md) | In-process OPA WebAssembly (`policy.wasm`) + authoritative server re-evaluation | Accepted | Compressed `policy.wasm` `> 2 MB`, browser P99 `> 5 ms`, OR `> 25%` rules require live external DB lookups |
| [ADR-004](adr/ADR-004-pluggable-enforcement-driver-contract.md) | Uniform `IEnforcementDriver` contract + SSoT-driven dynamic auto-selection | Accepted | Single eBPF/DPU fabric covers 100% of workloads OR `> 2` drivers break out of `IEnforcementDriver` contract |
| [ADR-005](adr/ADR-005-service-product-leases-over-raw-ip-tickets.md) | Ephemeral `ServiceSubscriptionLease` with TTL & active-flow circuit breakers | Accepted | Production telemetry coverage `< 95%` OR uncataloged legacy workloads `> 25%` after Gate 3 |
| [ADR-006](adr/ADR-006-batfish-digital-twin-and-gitops-reconciliation.md) | Offline Batfish AST Digital Twin + non-destructive GitOps/SuzieQ reconciliation | Accepted | Batfish incremental P95 `> 60s` OR mandatory Tier-0 vendor lacks Batfish parser |
| [ADR-007](adr/ADR-007-multi-target-airlock-publication-sanitization.md) | Single-source multi-target airlock publication with fail-closed zero-leak gates | Accepted | Any single zero-leak escape event OR `> 40%` internal/public narrative divergence |

---

## 10. Quality Requirements (ISO/IEC 25010 Scenarios)

| ID | Quality Attribute | Stimulus | Environment | Measurable Response | Verification Mechanism |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **QS-01** | **Performance Efficiency** | Developer edits a connectivity lease form in the Developer Portal Marketplace | Client browser / CLI executing in-process `policy.wasm` | Guardrail evaluation returns verdict + violation list in `< 1ms` (P99 `< 5ms`) with zero remote network calls. | `OpaGuardrailEvaluator.compile_wasm()` + Wasm benchmark |
| **QS-02** | **Security (Fail-Closed)** | Request specifies `ZONE_DEV_SANDBOX -> ZONE_AZURE_PCI` or cleartext port `80/23/21/69` to sensitive zone, OR OPA binary errors | Authoritative admission API & CI pipeline | Request rejected (`allowed=False`), explicit violation message logged, and `0` firewall rules generated across all 8 targets. | `opa test policies/guardrails_test.rego`; `run_opa_demo.py` |
| **QS-03** | **Resource Efficiency** | 10,000+ global rules exist across hybrid multi-cloud estate; a single rule connects AWS Billing to AWS DB | Multi-zone `TopologyRouter` + VMware ESXi NSX-T DFW | Untraversed firewalls receive `0` rules; NSX-T rules scope `Applied To` exclusively to target `NSGroup`, keeping ESXi kernel slot footprint `> 99%` smaller than global `DFW` scoping. | `TopologyRouter.filter_bundle_for_enforcement_point()`; NSX-T `scope` assertion |
| **QS-04** | **Reliability (Safety)** | A 90-day production lease reaches TTL expiry while `packets_transferred > 0` on live enforcers | Day-2 lifecycle reconciliation loop | Pruning halts automatically; lease transitions to `SAFETY_HOLD_ACTIVE_TRAFFIC`; `0` live rules deleted; owners paged. | Day-2 circuit-breaker unit & state-transition tests |
| **QS-05** | **Portability** | Organization replaces perimeter Check Point gateway with Palo Alto PAN-OS or migrates rules to NSX-T DFW | Declarative YAML desired state + `migration_bridge.py` | Target syntax regenerates with `0` edits to business lease YAML; reverse migration imports Check Point JSON and outputs valid NSX-T Policy API JSON. | `poc/aerleon_multivendor/run_demo.py` (8 targets + reverse bridge) |
| **QS-06** | **Maintainability & Zero-Leak** | PR modifies an ADR, diagram, schema, or public export script | CI pull request pipeline | `verify_architecture_drift.py` and `export_publications.py` verify 100% link/XML/SVG/schema parity and fail non-zero on any corporate identifier, `U+2194`, or private RFC 1918 lab IP. | `scripts/verify_architecture_drift.py`; `scripts/generate_status_summary.py --check` |

---

## 11. Risks and Technical Debt

| ID | Risk / Technical Debt Item | Severity | Grounded Codebase Evidence | Mitigation & Target Gate |
| :--- | :--- | :---: | :--- | :--- |
| **R-01** | **PoC Break-Glass RBAC Uses Trusted Dict Parameter (Awaiting Live IdP JWT/mTLS)** | **MEDIUM** *(Hardened in PoC)* | `guardrails.rego` enforces **Guardrail 6 (`BREAKGLASS_RBAC_VIOLATION`)** requiring verified `auth_context.role in {"secops-breakglass", "soc-incident-commander"}`, non-empty `actor`, drop-only `action == "DROP"`, and `INCIDENT-*` ticket, while `opa_evaluator.py` strips any untrusted client-supplied `auth_context` before OPA evaluation. | **Gate 2 Production Hardening:** Bind the server-side `auth_context` parameter to live cryptographic OIDC JWT / mTLS signature validation + dual-party incident attestation (see [State Transitions and Threats](state_transitions_and_threats.md)). |
| **R-02** | **In-Memory Driver State & Simulated Telemetry in PoC** | **HIGH** | `IllumioDriver`, `NsxtDfwDriver`, and `AerleonPerimeterDriver` store `_active_leases` in Python dicts and return deterministic simulated telemetry counters. | Replace in-memory dicts with persistent PostgreSQL/Git state store and live idempotent REST/gRPC vendor clients with `_MISSING` vs. `null` clearing semantics before Gate 2 Pilot. |
| **R-03** | **Missing Native Kubernetes `CiliumEbpfDriver`** | **MEDIUM** | `ssot_resolver.py` seeds `payment-api` with `FabricType.K8S_POD`, which currently falls back to `aerleon-perimeter` in `EnforcementManager`. | Implement and register `CiliumEbpfDriver` implementing `IEnforcementDriver` when onboarding Kubernetes squads in Gate 2. |
| **R-04** | **Static Single-Path BFS Topology Graph** | **MEDIUM** | `topology_router.py` reads static `routing_topology.json` and calculates one shortest BFS transit chain per zone pair. | Automate Nautobot -> `routing_topology.json` sync, validate against Batfish live routing snapshots, and extend BFS to multi-path when ECMP active-active hubs are adopted ([ADR-002](adr/ADR-002-two-tier-topology-routing-solver.md)). |
| **R-05** | **Legacy RFC 1918 Lab Subnets in PoC Sample Fixtures** | **LOW** | Existing sample policies under `poc/aerleon_multivendor/policies/` and `data/routing_topology.json` retain legacy lab CIDRs outside `docs/architecture/`. | `scripts/export_publications.py` rewrites prose documentation to RFC 5737 (`include_prose_ips=True`) while keeping PoC CIDR fixtures coherent (`include_prose_ips=False`) so runnable topology/policy demonstrations stay aligned until native RFC 5737 fixture migration. |

---

## 12. Glossary (Ubiquitous Language)

| Term | Definition |
| :--- | :--- |
| **4D RAEL Labels** | Four-dimensional dynamic workload label taxonomy (**Role, Application, Environment, Location**) synchronized from Nautobot SSoT to Illumio PCE to build IP-independent scoped rulesets. |
| **Anti-Corruption Layer (ACL)** | Architectural boundary (`IEnforcementDriver` and Aerleon exporters) translating vendor-agnostic domain leases into vendor-specific wire payloads without leaking vendor semantics back into the core domain. |
| **Applied To (`scope`)** | VMware NSX-T DFW directive restricting rule compilation strictly to the vNICs of participating `NSGroup` workloads rather than global ESXi clusters, reducing kernel rule slots by `> 99%`. |
| **Batfish Digital Twin** | Offline Abstract Syntax Tree (AST) network analyzer that mathematically verifies reachability, shadow rules, and isolation invariants prior to live deployment. |
| **Developer Portal Marketplace** | Vendor-neutral Internal Developer Portal surface (such as Backstage, Port.io, or ServiceNow) where service owners publish service contracts and consumers subscribe in one click. |
| **FirewallPolicyBundle** | Platform-agnostic Python dataclass (`models.py`) aggregating `NetworkObject`, `ServiceObject`, `PolicyRule`, and `NatRule` definitions prior to topology filtering and multi-vendor compilation. |
| **`IEnforcementDriver`** | Uniform abstract Python interface (`drivers/base.py`) implemented by heterogeneous enforcement adapters (`IllumioDriver`, `NsxtDfwDriver`, `AerleonPerimeterDriver`) for provisioning, revocation, telemetry, and Priority-0 quarantine. |
| **OPA WebAssembly (`policy.wasm`)** | Portable WebAssembly binary compiled from `enterprise.firewall.guardrails` Rego policy enabling `< 1ms` in-process policy evaluation in browsers, CLIs, and backend services. |
| **`ROGUE_RULE_ANOMALY`** | Non-destructive drift event raised by SuzieQ / reconciliation audits when an out-of-band manual change is detected on a live firewall, triggering triage without blindly overwriting emergency hotfixes. |
| **`SAFETY_HOLD_ACTIVE_TRAFFIC`** | Active-flow circuit breaker state triggered when an expiring or revoking lease still observes live packets (`packets_transferred > 0`), halting rule deletion to prevent production outages. |
| **`ServiceSubscriptionLease`** | Ephemeral, two-sided-consent domain contract granting a consumer application access to a published provider service contract for a bounded `duration_days` TTL. |
| **Two-Tier Topology Routing Solver** | `TopologyRouter` algorithm combining Longest Prefix Match zone resolution, local East-West enforcer lookup, and BFS North-South transit path composition for zero-waste rule placement. |
| **Zero-Trust Compliance Baseline** | Vendor-neutral regulatory and security guardrail baseline enforcing environment isolation, cleartext protocol bans, least-privilege blast radius limits, and full audit lineage (DORA, PCI-DSS 4.0, NIST SP 800-207). |
