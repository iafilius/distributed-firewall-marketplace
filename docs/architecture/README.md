<p align="center">
  <img src="assets/hero_banner.svg" alt="Distributed Firewall Marketplace — Intent-Driven, Multi-Platform Network Security Automation" width="100%" />
</p>

# Distributed Firewall Marketplace — Tier L Architecture-as-Code Hub

> **Intent-Driven, Multi-Platform Network Security Automation & Architecture-as-Code**

Welcome to the **Tier L Solution Architecture Blueprint** for the **Distributed Firewall Marketplace**. Every artifact in this suite is authored 100% vendor- and enterprise-neutral, grounded directly in the runnable multi-vendor PoC (`poc/aerleon_multivendor/`), and guarded continuously by automated CI fitness functions so architecture never drifts from code.

---

## Five-Layer Architecture-as-Code Stack

```text
+-------------------------------------------------------------------------------+
| LAYER 1: WHY & GUARDRAILS    -> 7 MADR 4.0 ADRs + Rejected Options +          |
|                                 Measurable Re-Check / Invalidation Triggers   |
+-------------------------------------------------------------------------------+
| LAYER 2: LANDSCAPE & IMPACT  -> arc42 (12 Sections) + C4 (L1-L3) + DDD +      |
|                                 ArchiMate 3.2 (4 XML Views / 3 Vector Views)  |
+-------------------------------------------------------------------------------+
| LAYER 3: CHANGE DELIVERY     -> 12 OpenSpec Behavioral Capability Specs       |
+-------------------------------------------------------------------------------+
| LAYER 4: DAY-2 & SECURITY    -> 4 State-Transition Matrices + 2 Sequences +   |
|                                 STRIDE Threat Matrix + Redaction Sink Map     |
+-------------------------------------------------------------------------------+
| LAYER 5: CI ENFORCEMENT      -> 7 JSON Schema Contracts + OPA Rego Tests +    |
|                                 Drift/Hygiene Gate + Deterministic Summary    |
+-------------------------------------------------------------------------------+
```

---

## Reading Paths by Audience

- **Executives & Architecture Review Board (ARB):** Start with [arc42 Sections 1–4](arc42_architecture.md#1-introduction-and-goals) (Goals, Two-Layer Support Boundary, Qualitative H/M/L TCO, 4-Gate Adoption Model), review [ADR-001](adr/ADR-001-composable-oss-over-monolithic-nspm.md), inspect [ArchiMate Operating Model](archimate/views/view_01_operating_model.svg) and [Technology & Roadmap View](archimate/views/view_03_technology_and_roadmap.svg), and check live readiness in [Status and Capability Summary](status_and_capability_summary.md).
- **Principal & Solution Architects:** Read the full [arc42 Software Architecture Document](arc42_architecture.md), inspect all 7 decisions in the [MADR 4.0 ADR Catalog](adr/README.md), and query the vendor-neutral [ArchiMate 3.2 Open Exchange XML](archimate/distributed_firewall_marketplace.archimate.xml) (enriched with 5 maintenance properties per core element).
- **Security Architecture & SecOps:** Review [Day-2 State Transitions, STRIDE Threat Model & Sensitive Output Sink Map](state_transitions_and_threats.md) (including the critical Gate 2 blocker on `emergency_override` cryptographic RBAC), [ADR-003 (OPA Wasm Guardrails)](adr/ADR-003-in-process-opa-wasm-guardrails.md), [guardrails.rego](../../poc/aerleon_multivendor/policies/guardrails.rego), and [guardrails_test.rego](../../policies/guardrails_test.rego).
- **Platform, Network & Driver Engineers:** Inspect [C4 L3 Components](diagrams/c4/c4_l3_components.svg), [DDD Bounded Contexts](diagrams/c4/ddd_bounded_contexts.svg), [ADR-002 (Topology Router)](adr/ADR-002-two-tier-topology-routing-solver.md), [ADR-004 (`IEnforcementDriver`)](adr/ADR-004-pluggable-enforcement-driver-contract.md), and the runnable PoC modules under `poc/aerleon_multivendor/src/`.

---

## Complete Artifact Index

### Layer 1: Architecture Decision Records (MADR 4.0)

- [ADR Catalog & Governance Index](adr/README.md)
- [ADR-001: Composable Open-Source Control Plane over Monolithic Commercial NSPM](adr/ADR-001-composable-oss-over-monolithic-nspm.md)
- [ADR-002: Two-Tier Topology Routing Solver for Zero-Waste Rule Placement](adr/ADR-002-two-tier-topology-routing-solver.md)
- [ADR-003: In-Process OPA WebAssembly Guardrails with Authoritative Server Verification](adr/ADR-003-in-process-opa-wasm-guardrails.md)
- [ADR-004: Pluggable `IEnforcementDriver` Contract and SSoT-Driven Dynamic Auto-Selection](adr/ADR-004-pluggable-enforcement-driver-contract.md)
- [ADR-005: Productized Ephemeral Service Subscription Leases over Raw IP-to-IP Tickets](adr/ADR-005-service-product-leases-over-raw-ip-tickets.md)
- [ADR-006: Offline Batfish Digital Twin Pre-Flight Verification and Non-Destructive GitOps Reconciliation](adr/ADR-006-batfish-digital-twin-and-gitops-reconciliation.md)
- [ADR-007: Single-Source Multi-Target Airlock Publication and Fail-Closed Zero-Leak Sanitization](adr/ADR-007-multi-target-airlock-publication-sanitization.md)

### Layer 2: arc42, Pure-Vector C4 / DDD Diagrams & ArchiMate 3.2

- [arc42 Software Architecture Document](arc42_architecture.md) (12 sections + Framework Crosswalk + ISO/IEC 25010 + Kruchten 4+1)
- [Status and Capability Summary](status_and_capability_summary.md) (auto-generated, deterministic, CI-verified)
- [C4 L1 — System Context](diagrams/c4/c4_l1_system_context.svg)
- [C4 L2 — Container Architecture](diagrams/c4/c4_l2_containers.svg)
- [C4 L3 — Core Components](diagrams/c4/c4_l3_components.svg)
- [DDD Bounded Contexts & Anti-Corruption Layer](diagrams/c4/ddd_bounded_contexts.svg)
- [ArchiMate 3.2 Open Exchange XML Model](archimate/distributed_firewall_marketplace.archimate.xml) and [ArchiMate Guide](archimate/README.md)
- [ArchiMate View 01 — Operating Model](archimate/views/view_01_operating_model.svg)
- [ArchiMate View 02 — Application Landscape](archimate/views/view_02_application_landscape.svg)
- [ArchiMate View 03 — Technology & 4-Gate Roadmap](archimate/views/view_03_technology_and_roadmap.svg)

### Layer 3: OpenSpec Behavioral Capability Specifications (12 Specs)

- [architecture-as-code-governance](../../openspec/specs/architecture-as-code-governance/spec.md)
- [configuration-management](../../openspec/specs/configuration-management/spec.md)
- [data-management-ssot](../../openspec/specs/data-management-ssot/spec.md)
- [enforcement-drivers](../../openspec/specs/enforcement-drivers/spec.md)
- [human-business-interaction](../../openspec/specs/human-business-interaction/spec.md)
- [multivendor-firewall-orchestration](../../openspec/specs/multivendor-firewall-orchestration/spec.md)
- [network-firewall-infrastructure](../../openspec/specs/network-firewall-infrastructure/spec.md)
- [publication-engine](../../openspec/specs/publication-engine/spec.md)
- [tools-landscape](../../openspec/specs/tools-landscape/spec.md)
- [universal-firewall-marketplace-whitepaper](../../openspec/specs/universal-firewall-marketplace-whitepaper/spec.md)
- [verification-testing](../../openspec/specs/verification-testing/spec.md)
- [visibility-telemetry](../../openspec/specs/visibility-telemetry/spec.md)

### Layer 4: Day-2 State Transitions, Sequences & STRIDE Security

- [Day-2 State Transitions, STRIDE Threat Model & Sensitive Output Sink Map](state_transitions_and_threats.md)
- [Sequence — Lease Request, OPA Wasm Guardrails & Multi-Platform Provisioning](diagrams/sequences/seq_lease_request_and_provision.svg)
- [Sequence — Day-2 Drift Detection, Safety Hold & Emergency Quarantine](diagrams/sequences/seq_day2_drift_and_quarantine.svg)

### Layer 5: Executable Contracts & CI Fitness Functions

- **7 JSON Schema Contracts:** [networks.schema.json](../../specs/schemas/networks.schema.json), [services.schema.json](../../specs/schemas/services.schema.json), [policies.schema.json](../../specs/schemas/policies.schema.json), [nat_policies.schema.json](../../specs/schemas/nat_policies.schema.json), [routing_topology.schema.json](../../specs/schemas/routing_topology.schema.json), [opa_request_input.schema.json](../../specs/schemas/opa_request_input.schema.json), [enforcement_routing_plan.schema.json](../../specs/schemas/enforcement_routing_plan.schema.json)
- **Policy-as-Code Tests:** [guardrails_test.rego](../../policies/guardrails_test.rego) against [guardrails.rego](../../poc/aerleon_multivendor/policies/guardrails.rego)
- **Architecture Drift & Hygiene Gate:** [verify_architecture_drift.py](../../scripts/verify_architecture_drift.py)
- **Deterministic Status Generator:** [generate_status_summary.py](../../scripts/generate_status_summary.py)
- **Reproducible Executive A4 PDF Builder:** [build_architecture_pdf.py](../../scripts/build_architecture_pdf.py)
- **Multi-Target Airlock Publication Spec:** [publication-engine/spec.md](../../openspec/specs/publication-engine/spec.md) (executed in the private source monorepo via `scripts/export_publications.py`)

---

## Local Verification & Build Commands

Run the full executable verification and demonstration pipeline from the repository root:

```bash
# 1. Verify Architecture-as-Code hygiene, live code counts, links, schemas, SVGs & ArchiMate XML
python3 scripts/verify_architecture_drift.py

# 2. Verify deterministic capability summary is byte-fresh
python3 scripts/generate_status_summary.py --check

# 3. Run OPA Rego guardrail unit tests
opa test poc/aerleon_multivendor/policies policies -v

# 4. Execute the 3 runnable multi-vendor PoC suites
python3 poc/aerleon_multivendor/run_demo.py
python3 poc/aerleon_multivendor/run_opa_demo.py
python3 poc/aerleon_multivendor/run_drivers_demo.py

# 5. Build the reproducible executive A4 PDF handbook (written to gitignored dist/docs/)
python3 scripts/build_architecture_pdf.py
```
