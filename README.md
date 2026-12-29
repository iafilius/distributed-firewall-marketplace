<p align="center">
  <img src="docs/architecture/assets/hero_banner.svg" alt="Distributed Firewall Marketplace — Intent-Driven, Multi-Platform Network Security Automation & Architecture-as-Code" width="100%" />
</p>

<p align="center">
  [![CI — Architecture, OPA & POC](https://github.com/iafilius/distributed-firewall-marketplace/actions/workflows/architecture-and-poc-ci.yml/badge.svg)](https://github.com/iafilius/distributed-firewall-marketplace/actions/workflows/architecture-and-poc-ci.yml)
  <img src="https://img.shields.io/badge/OPA_Rego-34%2F34_Passing-0284c7?style=flat-square" alt="OPA Rego 34/34 Passing" />
  <img src="https://img.shields.io/badge/Pytest-86%2B_Zero_Warnings-16a34a?style=flat-square" alt="Pytest Passing" />
  <img src="https://img.shields.io/badge/Architecture--as--Code-Tier_L-6366f1?style=flat-square" alt="Tier L Architecture-as-Code" />
  <img src="https://img.shields.io/badge/ArchiMate-3.2_Open_Exchange-0f766e?style=flat-square" alt="ArchiMate 3.2" />
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776ab?style=flat-square" alt="Python 3.12+" />
</p>

<h3 align="center">Intent-Driven, Multi-Platform Network Security Automation & Architecture-as-Code</h3>

<p align="center">
  Intent-driven, multi-platform network security automation: self-service firewall marketplace, sub-millisecond OPA WebAssembly guardrails, Two-Tier topology routing solver, pluggable enforcement drivers (NSX-T, Illumio, Aerleon), and executable Tier L Architecture-as-Code.
</p>

---

## Why This Architecture Exists

Traditional enterprise firewall workflows rely on manual IP-to-IP tickets that take weeks, break when workloads scale, and lock policies into vendor-specific syntax. **Distributed Firewall Marketplace** treats firewall rules as **100% derived artifacts**: service owners publish products, consumers subscribe in one click, **OPA WebAssembly** validates guardrails in under 1 ms, **Two-Tier Topology Routing** computes the exact traversed enforcers with zero waste, and **pluggable drivers** reconcile heterogeneous cloud, hypervisor, bare-metal, and perimeter fleets.

---

## Start Here — Role-Based Quick Navigation

| Audience | Recommended Entry Point | Key Artifacts |
| :--- | :--- | :--- |
| **Executives & Architecture Review Board (ARB)** | [**Architecture Hub**](docs/architecture/README.md) · [**arc42 SAD**](docs/architecture/arc42_architecture.md) | [ADR-001 (Composable OSS & Risk TCO)](docs/architecture/adr/ADR-001-composable-oss-over-monolithic-nspm.md) · [Operating Model View](docs/architecture/archimate/views/view_01_operating_model.svg) · [Live Capability Summary](docs/architecture/status_and_capability_summary.md) |
| **Platform & Network Engineers** | [**Runnable Multi-Vendor PoC**](poc/aerleon_multivendor/README.md) | [C4 System Context](docs/architecture/diagrams/c4/c4_l1_system_context.svg) · [C4 Containers](docs/architecture/diagrams/c4/c4_l2_containers.svg) · [Lease Provisioning Sequence](docs/architecture/diagrams/sequences/seq_lease_request_and_provision.svg) · [7 JSON Schemas](specs/schemas/policies.schema.json) |
| **Security Operations (SecOps) & Audit** | [**Day-2 State & STRIDE Map**](docs/architecture/state_transitions_and_threats.md) | [OPA Guardrails Policy](poc/aerleon_multivendor/policies/guardrails.rego) · [34 OPA Unit Tests](policies/guardrails_test.rego) · [Drift & Quarantine Sequence](docs/architecture/diagrams/sequences/seq_day2_drift_and_quarantine.svg) |
| **Enterprise Architects (EA Tooling)** | [**ArchiMate 3.2 Model Guide**](docs/architecture/archimate/README.md) | [Vendor-Neutral Open Exchange XML](docs/architecture/archimate/distributed_firewall_marketplace.archimate.xml) (imports into Archi, BiZZdesign, Sparx EA, LeanIX) |

---

## Five-Layer Architecture-as-Code Stack (Tier L)

| Layer | Pillars & Models | Executable Proof |
| :--- | :--- | :--- |
| **1. Why & Guardrails** | [**7 MADR 4.0 ADRs**](docs/architecture/adr/README.md) with rejected options & measurable re-check triggers | Enforced by `verify_architecture_drift.py` |
| **2. Landscape & Impact** | [**arc42 (12 sections)**](docs/architecture/arc42_architecture.md) · Pure-vector **C4 (L1–L3)** & **DDD** · **ArchiMate 3.2 XML** | Zero `<foreignObject>` SVGs · 5 maintenance properties per XML element |
| **3. Change Delivery** | **12 OpenSpec Capability Specs** (`openspec/specs/`) | Validated via `openspec validate --specs --strict` |
| **4. Day-2 & Security** | [**4 State-Transition Matrices**](docs/architecture/state_transitions_and_threats.md) · **STRIDE** · **6-Channel Redaction Sink Map** | Active-traffic circuit breaker (`SAFETY_HOLD_ACTIVE_TRAFFIC`) + RBAC drop-only break-glass |
| **5. CI Fitness Gates** | **7 JSON Schemas** · **34 OPA Tests** · **86+ Pytest Checks** · **Deterministic Status Summary** | Continuous CI (`-W error`, SHA-256 OPA install, routing-plan parity) |

---

## 30-Second Quickstart

### 1. Run the Multi-Vendor & Pluggable Enforcement PoC

```bash
# Multi-vendor compilation across 8 targets + Two-Tier topology solver + NAT + Check Point -> NSX-T migration
python3 poc/aerleon_multivendor/run_demo.py

# Sub-millisecond OPA WebAssembly guardrails (6 scenarios incl. RBAC drop-only break-glass & spoofing block)
python3 poc/aerleon_multivendor/run_opa_demo.py

# Pluggable IEnforcementDriver adapters (Illumio 4D RAEL, NSX-T DFW, Aerleon) + closed-loop telemetry
python3 poc/aerleon_multivendor/run_drivers_demo.py
```

### 2. Run the Full Architecture-as-Code & Security Verification Suite

```bash
opa test poc/aerleon_multivendor/policies policies -v
python3 scripts/verify_architecture_drift.py
python3 scripts/generate_status_summary.py --check
python3 scripts/build_architecture_pdf.py --preflight-only
pytest tests -v -W error
```

---

## Deep-Dive Blueprints & Reference Guides

| Document | Focus |
| :--- | :--- |
| [**Universal Distributed Firewall Marketplace Whitepaper**](docs/universal_firewall_marketplace_whitepaper.md) | End-to-end vendor-neutral executive & technical blueprint across 7 enforcement tiers |
| [**Composable Open-Source Architecture Blueprint**](docs/composable_architecture_blueprint.md) | Combining Aerleon, Batfish, OPA, Nautobot, and SuzieQ with zero vendor lock-in |
| [**Aerleon & Batfish: Multi-Vendor Compiler & Digital Twin Guide**](docs/aerleon_architecture_and_success_stories.md) | Policy-as-code compilation paired with offline AST reachability verification |
| [**Backstage Developer Portal Integration Blueprint**](docs/backstage_developer_portal_integration.md) | 1-click self-service catalog, Scaffolder templates, and real-time path debugger |
| [**OPA WebAssembly (Wasm) High-Speed Evaluation Guide**](docs/opa_webassembly_high_speed_evaluation_guide.md) | Compiling Rego policies into portable `.wasm` binaries for sub-millisecond linting |
| [**Distributed Firewall Solutions Comparison Matrix**](docs/distributed_firewall_solutions_matrix.md) | Commercial NSPMs (Tufin, AlgoSec, FireMon, Illumio) vs. Composable Open-Source |
| [**Illumio Core Integration & Nautobot SSoT Evaluation**](docs/illumio_integration_and_ssot_architecture_evaluation.md) | 4D RAEL dynamic labeling for bare-metal & Windows workloads alongside NSX-T |
| [**VMware NSX-T Enterprise DFW Mechanics & Aerleon Guide**](docs/nsxt_enterprise_dfw_mechanics_and_aerleon_guide.md) | In-kernel vNIC filtering, `Applied To` scoping (>99% slot reduction), and flow logging |

---

<details>
<summary><strong>Explore Pure-Vector Architecture Diagrams (C4, DDD, Sequences &amp; ArchiMate Views)</strong></summary>

* **C4 & Domain Architecture:** [L1 System Context](docs/architecture/diagrams/c4/c4_l1_system_context.svg) · [L2 Containers](docs/architecture/diagrams/c4/c4_l2_containers.svg) · [L3 Core Components](docs/architecture/diagrams/c4/c4_l3_components.svg) · [DDD Bounded Contexts](docs/architecture/diagrams/c4/ddd_bounded_contexts.svg)
* **Runtime Sequences:** [Self-Service Lease & Provisioning](docs/architecture/diagrams/sequences/seq_lease_request_and_provision.svg) · [Day-2 Drift, Safety Hold & Break-Glass Quarantine](docs/architecture/diagrams/sequences/seq_day2_drift_and_quarantine.svg)
* **ArchiMate 3.2 Viewpoints:** [Operating Model & Support Boundary](docs/architecture/archimate/views/view_01_operating_model.svg) · [Application Landscape](docs/architecture/archimate/views/view_02_application_landscape.svg) · [Technology & 4-Gate Roadmap](docs/architecture/archimate/views/view_03_technology_and_roadmap.svg)
* **Additional Whitepaper Visuals:** [`docs/assets/`](docs/assets/) and [`docs/diagrams/`](docs/diagrams/)

</details>
