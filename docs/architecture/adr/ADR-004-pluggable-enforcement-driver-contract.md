# ADR-004: Pluggable `IEnforcementDriver` Contract and SSoT-Driven Dynamic Auto-Selection

- Status: Accepted
- Date: 2026-12-29
- Deciders: Network Security Architecture, Infrastructure Platform Engineering, Hypervisor & Cloud Engineering
- Related Artifacts: [base.py](../../../poc/aerleon_multivendor/src/drivers/base.py), [manager.py](../../../poc/aerleon_multivendor/src/drivers/manager.py), [illumio.py](../../../poc/aerleon_multivendor/src/drivers/illumio.py), [nsxt.py](../../../poc/aerleon_multivendor/src/drivers/nsxt.py), [aerleon.py](../../../poc/aerleon_multivendor/src/drivers/aerleon.py), [ssot_resolver.py](../../../poc/aerleon_multivendor/src/drivers/ssot_resolver.py), [telemetry.py](../../../poc/aerleon_multivendor/src/drivers/telemetry.py)

## Context and Problem Statement

No single firewall technology can enforce microsegmentation uniformly across every enterprise compute fabric:

- **VMware ESXi virtual machines** achieve sub-20 microsecond agentless East-West filtering via VMware NSX-T Distributed Firewall (`vsip` kernel filter) scoped to dynamic `NSGroup` security tags.
- **Physical bare-metal Linux and Windows Server clusters** lack a hypervisor kernel datapath and require OS-native packet filtering (Windows Filtering Platform / `nftables`) orchestrated via 4D RAEL labels (Role, Application, Environment, Location) through Illumio Core (PCE + VEN).
- **Kubernetes pods** require identity-aware eBPF socket filtering (Cilium).
- **Physical perimeters and public cloud transit boundaries** require compiled ACLs and security groups (Check Point R80/R81, Palo Alto PAN-OS, Cisco IOS-XE, AWS SG/NFW, Azure NSG/Firewall) generated via Aerleon.

Without a clean abstraction boundary, adding a new microsegmentation vendor (or migrating workloads from bare-metal to ESXi or Kubernetes) forces rewrites across the Developer Portal Marketplace, lease state machine, telemetry debugger, and emergency quarantine workflows.

## Decision Drivers

- **Uniform Orchestration Contract:** Provisioning, test-mode auditing, revocation, live flow telemetry queries, and Priority-0 emergency quarantine MUST share one interface regardless of underlying vendor.
- **Zero-Waste Dynamic Object Compilation:** Drivers MUST compile dynamic identity constructs (Illumio 4D RAEL labels, NSX-T tag-based `NSGroup` + `Applied To` scoping) rather than static IP lists whenever the target fabric supports dynamic identity.
- **Automatic Fabric-Aware Selection:** Application owners MUST NOT select enforcement vendors; the orchestrator MUST inspect authoritative Nautobot SSoT workload metadata (`FabricType`, `location`, `environment`) and dispatch automatically—including dual dispatch when traffic crosses a physical perimeter or environment boundary.
- **Closed-Loop Day-2 Telemetry:** Every driver MUST expose standardized `FlowTelemetryResult` data so `"Test My Connection"` diagnostics and 30-day dormant lease pruning (`TelemetryEngine`) operate identically across all platforms.

## Considered Options

- **Option 1 (Chosen): Pluggable `IEnforcementDriver` ABC Contract + `EnforcementManager` Dynamic Auto-Selection.** Define a strict abstract base class `IEnforcementDriver` ([base.py](../../../poc/aerleon_multivendor/src/drivers/base.py)) with 8 contract members (`name`, `supported_fabrics`, `supports_workload`, `compile_dynamic_objects`, `provision_lease`, `revoke_lease`, `query_telemetry`, `emergency_quarantine`), implemented by modular vendor drivers (`IllumioDriver`, `NsxtDfwDriver`, `AerleonPerimeterDriver`, and future `CiliumDriver`), orchestrated by `EnforcementManager` backed by `NautobotSSoTResolver` and `TelemetryEngine`.
- **Option 2 (Rejected): Mandate a Single Universal In-Guest Host Agent Everywhere.** Deploy one host agent across all VMs, bare-metal hosts, containers, and cloud instances while eliminating NSX-T DFW and cloud-native security groups.
- **Option 3 (Rejected): Direct Vendor-Specific Branches Inside the Core Orchestrator.** Embed `if vendor == "illumio" ... elif vendor == "nsxt" ...` procedural calls directly inside API handlers and workflow jobs.
- **Option 4 (Rejected): Compile Everything Through Static IP-Based Aerleon Exporters Only.** Ignore dynamic label/tag APIs (Illumio 4D RAEL, NSX-T dynamic `NSGroup` tags) and emit static IP rules for all fabrics.

## Decision Outcome

Chosen option: **Option 1 (Pluggable `IEnforcementDriver` ABC Contract + `EnforcementManager` Dynamic Auto-Selection)**.

Key architectural invariants enforced by the implementation:

- **Fabric-to-Driver Binding:** `IllumioDriver` handles `FabricType.BARE_METAL` using 4D RAEL scoped rulesets (`env` + `loc` scope, `app` + `role` consumers/providers); `NsxtDfwDriver` handles `FabricType.ESXI_VM` using tag-based `NSGroup` expressions and mandatory `scope` (`Applied To`) to prevent ESXi kernel rule blowup; `AerleonPerimeterDriver` handles `FabricType.PERIMETER_GATEWAY` and `FabricType.CLOUD_VPC` (wrapping the 8 multi-vendor compilation targets).
- **Dual-Boundary Dispatch (`manager.py`):** When `consumer_ctx` and `provider_ctx` differ in `fabric_type`, `location`, or `environment`, `EnforcementManager.select_drivers_for_workloads()` automatically coordinates BOTH the primary workload microsegmentation driver AND `aerleon-perimeter`.
- **Safe Rollout Modes:** Every driver supports `EnforcementMode.TEST_MODE` (passive audit/illumination) and `EnforcementMode.ENFORCED_MODE` (active enforcement), allowing Gate 2 pilots to verify flow telemetry before enabling drops.
- **Unified Telemetry & Quarantine:** `TelemetryEngine` polls all drivers indexed for a `lease_id` to power real-time diagnostics (`diagnose_connection`) and 30-day zombie lease audits (`audit_dormant_leases`), while `EnforcementManager.emergency_quarantine()` triggers Priority-0 isolation across every driver supporting the compromised workload.

## Pros and Cons of the Options

### Option 1: Pluggable `IEnforcementDriver` Contract + Dynamic Auto-Selection

- Good, because adding a new driver (for example, `CiliumEbpfDriver` for `FabricType.K8S_POD` or a DPU driver) requires zero changes to `EnforcementManager`, `TelemetryEngine`, or the Developer Portal Marketplace.
- Good, because each fabric uses its highest-performance native construct (hypervisor `vsip` for ESXi, WFP/`nftables` via PCE for bare-metal, native SGs/NSGs/ACLs for cloud and perimeter).
- Good, because Nautobot SSoT remains the single master of workload metadata, preventing vendor control planes from becoming competing sources of truth.
- Bad, because the least-common-denominator interface requires careful extension when a driver needs asynchronous commit polling or multi-step batching (for example, Illumio PCE draft-to-active batching or Check Point `publish` locks).

### Option 2: Single Universal In-Guest Host Agent Everywhere

- Good, because it simplifies tooling to one vendor console.
- Bad, because in-guest agents add OS kernel maintenance risk on hypervisor VMs (where NSX-T is agentless), fail to protect appliances/mainframes/cloud PaaS endpoints, and introduce single-vendor commercial lock-in.

### Option 3: Direct Vendor-Specific Branches in Core Orchestrator

- Good, because it avoids designing an abstract contract upfront.
- Bad, because every new enforcement target or telemetry requirement multiplies conditional complexity across the entire codebase and breaks unit testability.

### Option 4: Static IP-Based Aerleon Exporters Only

- Good, because one text-based compilation model covers all devices.
- Bad, because static IP rules churn on every VM migration, autoscaling event, or container reschedule, forfeiting sub-5-second dynamic tag-based group membership updates.

## Consequences

- **Positive:** Clean Anti-Corruption Layer separating domain leases (`ServiceSubscriptionLease`) from vendor wire schemas (Illumio PCE REST JSON, NSX-T Policy API JSON, Aerleon terms).
- **Positive:** Verified in `poc/aerleon_multivendor/run_drivers_demo.py` across all 6 end-to-end orchestration, dual-dispatch, telemetry, dormant pruning, and quarantine scenarios.
- **Negative / Trade-off:** Current PoC drivers store `_active_leases` in memory and simulate telemetry counters; production Gate 2 adapters MUST implement idempotent REST/gRPC clients with optimistic locking, retry backoff, persistent lease-to-driver state mapping, and explicit `null`-clearing semantics (see [State Transitions and Threats](../state_transitions_and_threats.md)).
- **Known Gap Noted:** `NautobotSSoTResolver` currently registers a `FabricType.K8S_POD` workload (`payment-api`), which falls back to `aerleon-perimeter` until the dedicated `CiliumEbpfDriver` is implemented.

## Re-Check / Invalidation Triggers

Re-open and re-evaluate this ADR if ANY of the following measurable conditions occur:

1. **Fabric Consolidation:** A single hardware DPU or kernel eBPF platform achieves verified production coverage across 100% of ESXi, bare-metal Windows/Linux, Kubernetes, and cloud workloads (eliminating the need for heterogeneous drivers).
2. **Contract Leakage:** More than 2 production drivers require vendor-specific out-of-band methods outside `IEnforcementDriver` to complete routine provisioning, drift reconciliation, or revocation (requires evolving `IEnforcementDriver` to a v2 transactional/batch interface with `plan_diff()` and `reconcile()`).
3. **API Rate-Limit Contention:** Per-lease atomic commits against Illumio PCE or Check Point Management API exceed vendor lock/rate limits under concurrent developer demand (requires introducing a coalescing batch commit queue inside the driver layer).
4. **Kubernetes Microsegmentation Onboarding:** Onboarding `FabricType.K8S_POD` production squads at Gate 2 triggers mandatory implementation and registration of a native `CiliumEbpfDriver` so pod-to-pod traffic does not fall back to `aerleon-perimeter`.
