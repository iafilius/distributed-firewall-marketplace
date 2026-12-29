# ADR-001: Composable Open-Source Control Plane over Monolithic Commercial NSPM

- Status: Accepted
- Date: 2026-12-29
- Deciders: Enterprise Security Architecture, Network Platform Engineering, Architecture Review Board (ARB)
- Related Artifacts: [arc42 Architecture Document](../arc42_architecture.md), [State Transitions and Threats](../state_transitions_and_threats.md), [ArchiMate Operating Model](../archimate/views/view_01_operating_model.svg)

## Context and Problem Statement

Hybrid enterprises operate security enforcement across at least eight distinct datapaths: hypervisor distributed firewalls (VMware NSX-T DFW), public cloud microsegmentation and perimeter gateways (AWS Security Groups, AWS Network Firewall, Azure NSG, Azure Firewall), physical perimeter appliances (Check Point R80/R81, Palo Alto PAN-OS), datacenter routing/switching ACLs (Cisco IOS/IOS-XE, SONiC), container eBPF meshes (Kubernetes/Cilium), and bare-metal/Windows host firewalls (Illumio Core / WFP / `nftables`).

Managing connectivity across this heterogeneous estate via manual ITSM tickets causes multi-week lead times, orphaned "zombie" rules, and vendor lock-in. The Architecture Review Board must decide whether to procure a monolithic commercial Network Security Policy Management (NSPM) suite, write custom point-to-point ITSM-to-firewall scripts, or compose a decoupled open-source control plane anchored on industry-standard primitives (Internal Developer Portal, Open Policy Agent WebAssembly, Nautobot SSoT, Google Aerleon, Batfish, SuzieQ, and pluggable enforcement drivers).

## Decision Drivers

- **Eliminate Multi-Vendor Lock-In:** Policy intent MUST survive underlying firewall vendor migrations (for example, migrating legacy Check Point rulebases to VMware NSX-T DFW or Palo Alto PAN-OS without rewriting application connectivity contracts).
- **Sub-Millisecond Shift-Left Governance:** Security guardrails MUST validate developer intent in `< 1ms` at the Developer Portal Marketplace submission boundary before any pull request or ticket enters review.
- **Mathematical Pre-Flight Safety:** Every change MUST be formally verified for reachability, shadowing, and zero-trust isolation before touching live production hardware.
- **Clear Operational Supportability:** Enterprise support responsibilities between commercial infrastructure vendors and internal automation maintainers MUST be contractually unambiguous.
- **Transparent Risk and TCO Governance:** Architectural selection MUST evaluate qualitative multi-year operational risk and cost profiles honestly without relying on fabricated monetary ROI claims.
- **Regulatory Auditability:** Every rule across all enforcers MUST trace cryptographically to a business service lease, change ticket, policy evaluation verdict, and live flow telemetry for DORA, PCI-DSS 4.0, and NIST SP 800-207 audits.

## Considered Options

- **Option 1 (Chosen): Composable Open-Source Control Plane with Pluggable Commercial Enforcement Drivers.** Assemble best-of-breed open-source components (Backstage-compatible Developer Portal Marketplace, OPA WebAssembly, Nautobot SSoT, Aerleon multi-vendor compiler, Batfish Digital Twin, SuzieQ observability) integrated via a thin custom orchestration glue layer (`TopologyRouter`, `EnforcementManager`, `IEnforcementDriver`) that drives commercial and open enforcement datapaths.
- **Option 2 (Rejected): Monolithic Commercial NSPM Suite (e.g., Tufin, AlgoSec, FireMon).** Procure a single closed-source NSPM platform to handle change workflow, topology calculation, compliance checks, and vendor provisioning.
- **Option 3 (Rejected): Custom Point-to-Point ITSM Ticket Scripting.** Glue ServiceNow catalog items directly to Check Point, NSX-T, and cloud APIs using bespoke Ansible playbooks or Python webhook scripts.
- **Option 4 (Rejected): Fully Bespoke In-House Compiler and Verifier.** Build a proprietary policy compiler, routing graph simulator, and policy engine entirely from scratch without Aerleon, OPA, or Batfish.

## Decision Outcome

Chosen option: **Option 1 (Composable Open-Source Control Plane with Pluggable Commercial Enforcement Drivers)**, because no single commercial NSPM provides sub-millisecond client-side WebAssembly policy guardrails, open GitOps desired-state compilation across eight vendor targets, offline AST formal verification, and vendor-neutral migration bridges without imposing proprietary IPAM/workflow lock-in.

### Two-Layer Support Boundary

To eliminate ambiguity regarding production accountability for open-source components, this decision establishes a strict **Two-Layer Support Boundary**:

| Support Layer | Scope of Assets | Accountable Owner | Escalation & Support Mechanism |
| :--- | :--- | :--- | :--- |
| **Layer 1: Infrastructure, Hypervisor, Cloud & Commercial Enforcers** | VMware NSX-T, Check Point R80/R81, Palo Alto PAN-OS, Cisco IOS-XE, AWS SG/NFW, Azure NSG/Firewall, Illumio Core PCE/VEN, Physical Underlay Switches | Enterprise Infrastructure Operations & Commercial Hardware/Cloud Vendors | Commercial Vendor ProSupport / Enterprise SLAs (24x7 P1 hardware, kernel datapath, OS, and control-plane API support). |
| **Layer 2: Automation Control Plane & Policy-as-Code** | Developer Portal Marketplace plugin, OPA Rego/Wasm policies, Nautobot SSoT (optional commercial Enterprise support), Aerleon exporters, Batfish verifier, `IEnforcementDriver` glue, GitOps CI/CD | Internal Network & Security Platform Engineering Team + Upstream OSS Communities | Internal Platform Engineering on-call runbooks, pinned release tags, automated CI fitness functions, and optional commercial support subscriptions for Nautobot / Batfish / Backstage if required at Gate 2. |

### Qualitative Cost-as-Risk TCO (Year 1 to Year 3)

Ratings use qualitative **Low (L) / Medium (M) / High (H)** risk-weighted cost tiers rather than speculative currency estimates:

| Cost / Risk Dimension | Option 1: Composable OSS (Chosen) — Y1 / Y2 / Y3 | Option 2: Monolithic NSPM — Y1 / Y2 / Y3 | Option 3: Custom ITSM Scripts — Y1 / Y2 / Y3 |
| :--- | :---: | :---: | :---: |
| **Commercial License & Per-Device Scaling Cost** | **L / L / L** (OSS control plane; pay only for Layer 1 datapaths) | **H / H / H** (Per-firewall, per-VPC, and per-node license escalators) | **L / L / L** (No NSPM license) |
| **Initial Platform Engineering Effort** | **M / L / L** (Glue layer + schemas + CI gates) | **M / M / L** (Vendor PS onboarding + custom connectors) | **L / M / H** (Quick start, severe maintenance cliff) |
| **Vendor Lock-In & Migration Friction** | **L / L / L** (Swappable exporters & `IEnforcementDriver`) | **H / H / H** (Proprietary DB, workflow, and rule format) | **H / H / H** (Hardcoded vendor API calls) |
| **Change-Induced Outage & Shadow-Rule Risk** | **L / L / L** (Batfish AST proof + active-flow circuit breakers) | **M / M / M** (Heuristic topology checks; limited cloud/eBPF parity) | **H / H / H** (No formal reachability or shadow verification) |
| **Day-2 Maintenance & Upgrade Burden** | **M / M / L** (Upstream OSS upgrades guarded by CI regression suite) | **M / M / M** (Vendor upgrade windows & connector lag) | **M / H / H** (Brittle API breakage and tribal knowledge) |
| **Audit & Compliance Evidence Effort** | **L / L / L** (Automated Git + OPA + Batfish + telemetry binders) | **M / L / L** (Built-in reports, gaps on K8s/cloud microsegmentation) | **H / H / H** (Manual screenshot and log correlation) |

### 4-Gate Enterprise Adoption Model

Production rollout is governed by four explicit, reversible architecture gates:

1. **Gate 0 — ARB Architecture Approval:** Approve the Tier L Architecture-as-Code blueprint (`arc42`, 7 MADR 4.0 ADRs, ArchiMate 3.2 model, JSON Schema contracts, and STRIDE threat mitigations including cryptographic RBAC for break-glass overrides).
2. **Gate 1 — Runnable Multi-Vendor Demo Verification:** Validate the runnable PoC (`poc/aerleon_multivendor/run_demo.py`, `run_opa_demo.py`, `run_drivers_demo.py`) demonstrating 8 vendor compilation targets, `< 1ms` OPA Wasm compilation, Check Point -> NSX-T reverse migration, and 3 pluggable enforcement drivers with automated CI drift and Rego test gates passing at 100%.
3. **Gate 2 — Scoped Production Pilot Go/No-Go:** Onboard 2–3 non-critical application squads across one hypervisor zone and one public cloud VPC in `test-mode` (audit/illumination) first, verifying Nautobot live sync, Batfish snapshot runtime `< 30s`, active-flow circuit breakers, and operational runbooks before promoting to `enforced-mode`.
4. **Gate 3 — Production Waves & Legacy Sunset:** Scale wave-by-wave across PCI/core production zones, migrate legacy perimeter rules through the Check Point -> Agnostic YAML -> NSX-T pipeline, and decommission manual IP-to-IP firewall ticket queues.

## Pros and Cons of the Options

### Option 1: Composable Open-Source Control Plane with Pluggable Commercial Enforcement Drivers

- Good, because ~80% of heavy lifting (policy compilation, AST verification, policy-as-code, IPAM SSoT, network observability) is delegated to battle-tested open-source engines rather than custom code.
- Good, because Layer 1 commercial enforcement platforms (NSX-T, Illumio, Check Point, Palo Alto, AWS, Azure) retain full vendor ProSupport while remaining swappable behind `IEnforcementDriver` and Aerleon exporters.
- Good, because GitOps desired state enables deterministic time-travel audits, surgical per-lease rollbacks, and zero-backup disaster recovery rehydration.
- Bad, because the internal Platform Engineering team must own integration glue, upstream dependency upgrades, and Layer 2 operational SLAs.

### Option 2: Monolithic Commercial NSPM Suite

- Good, because a single vendor provides out-of-the-box commercial support and pre-built enterprise compliance dashboards.
- Bad, because per-device / per-cloud-account licensing scales steeply as microservices, VPCs, and Kubernetes clusters proliferate.
- Bad, because monolithic NSPMs rarely support sub-millisecond in-browser WebAssembly guardrails, developer-first Backstage service marketplaces, or seamless Kubernetes eBPF + hypervisor + host WFP orchestration under one open GitOps contract.

### Option 3: Custom Point-to-Point ITSM Ticket Scripting

- Good, because initial proof-of-concept delivery for a single firewall vendor is fast.
- Bad, because it automates the generation of raw IP-to-IP rules without solving topology routing, rule shadowing, active-flow decommissioning safety, or multi-vendor portability ("automating bad rules faster").

### Option 4: Fully Bespoke In-House Compiler and Verifier

- Good, because every behavior could be tailored to internal requirements without external dependencies.
- Bad, because re-implementing multi-vendor firewall compilers (Aerleon) and formal network data-plane analyzers (Batfish) incurs massive engineering cost and correctness risk.

## Consequences

- **Positive:** Achieves `< 60s` automated self-service provisioning, `< 1ms` client-side guardrail feedback, zero vendor lock-in across 8 enforcement platforms, and continuous compliance evidence generation.
- **Positive:** Clearly partitions vendor ProSupport (Layer 1) from internal automation maintenance (Layer 2).
- **Negative / Trade-off:** Requires dedicated Platform Engineering ownership for Layer 2 upgrades, API schema evolution, and CI fitness function maintenance.
- **Neutral:** Commercial microsegmentation tools (such as Illumio Core for bare-metal/Windows and VMware NSX-T for ESXi) remain first-class execution engines rather than being replaced, preserving existing infrastructure investments.

## Re-Check / Invalidation Triggers

Re-open and re-evaluate this ADR if ANY of the following measurable conditions occur:

1. **Staffing / Maintenance Threshold:** Layer 2 automation control-plane maintenance consumes more than 30% of Platform Engineering sprint capacity for two consecutive quarters during or after Gate 2 pilot operations.
2. **Upstream Abandonment:** Any core Layer 2 OSS pillar (Aerleon, Open Policy Agent, Batfish, or Nautobot) goes more than 12 months without security patches or loses compatibility with a mandatory Layer 1 firewall OS upgrade.
3. **Commercial Feature Parity Breakthrough:** A commercial NSPM vendor offers open GitOps YAML sovereignty, `< 1ms` Wasm client guardrails, full 8-target parity (including Kubernetes Cilium eBPF and VMware NSX-T scoped DFW), and predictable flat licensing that outperforms the composable model on risk-adjusted TCO.
4. **Gate 2 Pilot Failure:** The Gate 2 pilot fails to achieve `< 5%` manual SecOps escalation rate on compliant self-service leases or records a single production outage caused by control-plane compilation defects.
