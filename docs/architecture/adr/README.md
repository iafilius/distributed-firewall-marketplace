# Architecture Decision Records (MADR 4.0)

This catalog records the architectural decisions that govern the **Distributed Firewall Marketplace** platform. Every record conforms to **MADR 4.0**, documents rejected alternatives alongside trade-offs, and defines explicit, measurable **Re-Check / Invalidation Triggers** so neither human teams nor automated agents inadvertently re-introduce solved failure modes.

## ADR Registry

| ID | Title | Status | Date | Primary Bounded Context | Primary Re-Check / Invalidation Trigger |
| :--- | :--- | :---: | :---: | :--- | :--- |
| [ADR-001](ADR-001-composable-oss-over-monolithic-nspm.md) | Composable Open-Source Control Plane over Monolithic Commercial NSPM | Accepted | 2026-12-29 | Platform Strategy & Governance | A commercial NSPM natively delivers `< 1ms` in-browser Wasm guardrails, open multi-vendor AST verification, and zero-lock-in driver portability without proprietary IPAM lock-in, OR OSS maintainer overhead exceeds the Gate 2 pilot staffing cap. |
| [ADR-002](ADR-002-two-tier-topology-routing-solver.md) | Two-Tier Topology Routing Solver for Zero-Waste Rule Placement | Accepted | 2026-12-29 | Topology & Policy Compilation | Dynamic ECMP / asymmetric multi-path BGP routing diverges from the static zone adjacency graph in `routing_topology.json`, OR rule compilation latency exceeds 5 seconds for 50,000+ rules. |
| [ADR-003](ADR-003-in-process-opa-wasm-guardrails.md) | In-Process OPA WebAssembly Guardrails with Authoritative Server Verification | Accepted | 2026-12-29 | Governance & Guardrails | Compiled `policy.wasm` bundle exceeds 2 MB compressed, browser evaluation P99 exceeds 5 ms, OR an enterprise policy requires real-time external database lookups incompatible with bundled data snapshots. |
| [ADR-004](ADR-004-pluggable-enforcement-driver-contract.md) | Pluggable `IEnforcementDriver` Contract and SSoT-Driven Dynamic Auto-Selection | Accepted | 2026-12-29 | Enforcement & Telemetry | A unified eBPF/DPU fabric covers 100% of bare-metal, Windows, ESXi, Kubernetes, and perimeter workloads, OR a target vendor requires stateful transaction semantics that cannot be expressed through `IEnforcementDriver`. |
| [ADR-005](ADR-005-service-product-leases-over-raw-ip-tickets.md) | Productized Ephemeral Service Subscription Leases over Raw IP-to-IP Tickets | Accepted | 2026-12-29 | Marketplace & Lease Lifecycle | Telemetry coverage drops below 95% of production enforcers (breaking active-flow circuit breakers), OR legacy non-catalog workloads exceed 25% of change volume after Gate 3 production waves. |
| [ADR-006](ADR-006-batfish-digital-twin-and-gitops-reconciliation.md) | Offline Batfish Digital Twin Pre-Flight Verification and Non-Destructive GitOps Reconciliation | Accepted | 2026-12-29 | Verification & Reconciliation | Batfish snapshot analysis P95 exceeds 60 seconds on the production estate, OR a mandatory Tier-0 enforcement vendor lacks a supported Batfish configuration parser. |
| [ADR-007](ADR-007-multi-target-airlock-publication-sanitization.md) | Single-Source Multi-Target Airlock Publication and Fail-Closed Zero-Leak Sanitization | Accepted | 2026-12-29 | Publication & Assurance | A single false-negative leak escapes the post-export verifier, OR public and internal documentation diverge to the point where regex sanitization can no longer preserve semantic accuracy. |

## Governance and Lifecycle Rules

- **Status Values:** `Proposed`, `Accepted`, `Deprecated`, or `Superseded by ADR-NNN`.
- **Mandatory Sections:** Every `ADR-NNN-*.md` file MUST include `Status`, `Date`, `Context and Problem Statement`, `Decision Drivers`, `Considered Options`, `Decision Outcome`, `Pros and Cons of the Options`, `Consequences`, and `Re-Check / Invalidation Triggers`.
- **CI Verification:** Automated drift checks in [verify_architecture_drift.py](../../../scripts/verify_architecture_drift.py) enforce that every ADR file is registered in this index and satisfies all MADR 4.0 structural invariants.
- **Navigation:** Return to the [Architecture Hub](../README.md) or read the [arc42 Software Architecture Document](../arc42_architecture.md).
