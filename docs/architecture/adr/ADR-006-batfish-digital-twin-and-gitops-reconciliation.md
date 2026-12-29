# ADR-006: Offline Batfish Digital Twin Pre-Flight Verification and Non-Destructive GitOps Reconciliation

- Status: Accepted
- Date: 2026-12-29
- Deciders: Network Engineering, Site Reliability Engineering (SRE), Security Operations
- Related Artifacts: [verification-testing spec](../../../openspec/specs/verification-testing/spec.md), [configuration-management spec](../../../openspec/specs/configuration-management/spec.md), [visibility-telemetry spec](../../../openspec/specs/visibility-telemetry/spec.md), [Day-2 Sequence Diagram](../diagrams/sequences/seq_day2_drift_and_quarantine.svg)

## Context and Problem Statement

Compiling multi-vendor firewall configurations from declarative YAML solves syntax generation, but syntax correctness alone does not guarantee network safety. A syntactically valid rule can still:

- Be completely shadowed by an earlier broad deny or allow rule, creating dead policy bloat.
- Fail to deliver end-to-end reachability because an intermediate transit router, NAT rule, or cloud route table drops or blackholes the flow.
- Accidentally open lateral-movement paths between isolated tenant VRFs or PCI-DSS zones.

Furthermore, on Day 2, imperative SSH/Ansible push loops exhibit multi-hour execution times across large switch/firewall estates and lack safe drift semantics: blindly overwriting an emergency 3:00 AM manual hotfix on a live firewall risks re-breaking production, whereas ignoring drift destroys compliance integrity.

## Decision Drivers

- **Mathematical Pre-Flight Proof:** Every pull request modifying firewall or routing desired state MUST be mathematically verified against live device configurations and routing tables BEFORE any production datapath is modified.
- **Zero-Shadowing and Isolation Guarantees:** CI MUST automatically block shadowed rules, unintended cross-VRF leaks, and route blackholes.
- **Non-Destructive Drift Detection:** Out-of-band manual changes on live devices MUST be detected continuously (via SuzieQ / controller state polling) and flagged as `ROGUE_RULE_ANOMALY` without blindly deleting emergency hotfixes.
- **Surgical Rollback and Zero-Backup DR:** Reverting a faulty lease MUST be surgical (`dfwctl rollback --lease-id <id>`) without reverting unrelated concurrent squad deployments, and full infrastructure policy state MUST be rehydratable purely from Git + Nautobot SSoT.

## Considered Options

- **Option 1 (Chosen): Offline Batfish AST Digital Twin Pre-Flight + Declarative GitOps Reconciliation with Non-Destructive SuzieQ Drift Detection.** Parse candidate Aerleon-compiled configs alongside live routing snapshots inside an offline Batfish Abstract Syntax Tree (AST) digital twin in CI (`< 15s` target for PR diffs) to prove reachability, zero shadowing, and isolation invariants. Reconcile approved Git commits declaratively via target APIs/gNMI, continuously detect live drift with SuzieQ, flag out-of-band edits as `ROGUE_RULE_ANOMALY`, and support surgical per-lease rollback.
- **Option 2 (Rejected): Live Production Canary Packet Probing Only (No Offline Simulation).** Push rules directly to production firewalls and verify connectivity afterward with synthetic ICMP/TCP probes.
- **Option 3 (Rejected): Imperative Ansible/SSH Push Playbooks with Blind Overwrite Reconciliation.** Use imperative playbooks to push CLI commands and overwrite any manual drift automatically on a cron schedule.
- **Option 4 (Rejected): Hardware Mirror Staging Lab for Every Change.** Maintain a 1:1 physical hardware twin of every perimeter firewall, router, and cloud VPC to test changes before production.

## Decision Outcome

Chosen option: **Option 1 (Offline Batfish AST Digital Twin + Declarative GitOps Reconciliation with Non-Destructive Drift Detection)**.

The verification and reconciliation loop operates across three deterministic stages:

1. **Pre-Flight Digital Twin (`Batfish`):** On every lease PR or migration batch, Batfish ingests the current production config snapshot plus candidate compiled outputs (`targeted_*.json`, `*.sh`, `*.txt`, `*.set`, plus `checkpoint_nat_rules.sh` / `nsxt_nat_rules.json`) and asserts:
   - *Positive Reachability:* Permitted source -> destination:port flows succeed end-to-end across all traversed hops and NAT translations.
   - *Zero Shadowing:* No new rule is shadowed by an existing rule, and no existing rule becomes unreachable.
   - *Negative Isolation:* Prohibited ports (for example, `TCP/22`, `TCP/23`, `TCP/80` into sensitive zones) and cross-sandbox paths remain mathematically unreachable.
2. **Declarative Reconciliation & Surgical Rollback:** Merged Git commits act as the immutable desired-state ledger. Each lease compiles to an isolated, tagged construct so rolling back a single lease (`dfwctl rollback --lease-id <id>`) recompiles and prunes only that lease without reverting concurrent deployments from other squads.
3. **Continuous Non-Destructive Drift Detection (`SuzieQ` / Controller Audit):** Continuous state snapshots compare live datapaths against Git desired state. Out-of-band rules trigger `ROGUE_RULE_ANOMALY` alerts and automated codification/removal tickets rather than destructive blind overwrites, preserving incident stability while closing audit gaps.

## Pros and Cons of the Options

### Option 1: Offline Batfish AST Digital Twin + Non-Destructive GitOps Reconciliation

- Good, because formal data-plane verification catches routing blackholes, NAT mismatches, and shadowed rules BEFORE packets ever hit production.
- Good, because offline software AST simulation costs a fraction of a physical hardware mirror lab and runs inside ephemeral CI runners.
- Good, because non-destructive drift detection (`ROGUE_RULE_ANOMALY`) prevents GitOps reconciliation from fighting SecOps engineers during active P1 incidents.
- Bad, because Batfish requires clean, up-to-date configuration snapshots from all participating network devices and has varying parser depth across newer proprietary cloud/microsegmentation APIs.

### Option 2: Live Production Canary Probing Only

- Good, because it tests real datapaths end-to-end.
- Bad, because it only detects misconfigurations AFTER a faulty policy has already been deployed to production, and probes cannot mathematically prove the *absence* of unauthorized shadow paths across all possible packet headers.

### Option 3: Imperative Ansible/SSH Push with Blind Overwrite

- Good, because many legacy operations teams already know Ansible syntax.
- Bad, because imperative SSH loops scale poorly (multi-hour runtimes on large switch fleets), offer no formal pre-flight verification, and blindly wipe out emergency incident hotfixes.

### Option 4: 1:1 Physical Hardware Staging Lab

- Good, because it replicates physical ASIC and vendor firmware quirks faithfully.
- Bad, because capital expenditure, rack space, and keeping a physical lab synchronized with live multi-cloud routing state are prohibitively expensive and still miss ephemeral cloud VPC drift.

## Consequences

- **Positive:** Establishes a mathematical safety net before live deployment, backing the zero-outage guarantee required for Gate 2 Pilot and Gate 3 Production Waves.
- **Positive:** Enables zero-backup disaster recovery rehydration: any corrupted firewall configuration can be rebuilt deterministically from Git desired state + Nautobot SSoT.
- **Negative / Trade-off:** Requires automated, credential-scoped snapshot harvesting of live router/firewall configs into the private CI environment and strict sanitization so snapshots never leave the private security boundary.
- **Scope Note:** In the current runnable PoC, `TopologyRouter` and `OpaGuardrailEvaluator` execute locally while Batfish and SuzieQ are specified as Tier 3 / Tier 4 production pipeline stages in [verification-testing spec](../../../openspec/specs/verification-testing/spec.md) and scheduled for live integration at Gate 2.

## Re-Check / Invalidation Triggers

Re-open and re-evaluate this ADR if ANY of the following measurable conditions occur:

1. **Pre-Flight Latency Breach:** Batfish incremental snapshot verification P95 exceeds **60 seconds** on the production config estate, threatening the `< 60s` developer self-service SLA (requires incremental snapshot caching, zone-scoped Batfish partitions, or parallel worker sharding).
2. **Vendor Parser Gap:** A mandatory Tier-0 enforcement vendor (for example, a new NSX-T Policy API construct, Illumio RAEL scope feature, or Cilium eBPF CRD) lacks a Batfish parser and accounts for > 20% of production flows without a custom translator/verifier.
3. **Chronic Unreconciled Drift:** `ROGUE_RULE_ANOMALY` tickets remain unresolved for more than **7 business days** across > 5% of production firewalls (requires tightening out-of-band CLI write access via PAM/JIT break-glass and enforcing scheduled auto-remediation windows after owner acknowledgment).
4. **Snapshot Staleness:** Production config snapshot age exceeds **15 minutes** during peak change windows, causing false-positive or false-negative Batfish verdicts.
