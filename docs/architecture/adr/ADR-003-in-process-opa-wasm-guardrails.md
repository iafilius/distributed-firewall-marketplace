# ADR-003: In-Process OPA WebAssembly Guardrails with Authoritative Server Verification

- Status: Accepted
- Date: 2026-12-29
- Deciders: Security Architecture, Governance & Compliance, Platform Engineering
- Related Artifacts: [guardrails.rego](../../../poc/aerleon_multivendor/policies/guardrails.rego), [opa_evaluator.py](../../../poc/aerleon_multivendor/src/opa_evaluator.py), [guardrails_test.rego](../../../policies/guardrails_test.rego), [State Transitions and Threats](../state_transitions_and_threats.md)

## Context and Problem Statement

Enterprise firewall self-service fails when developers only discover security policy violations (such as requesting cleartext HTTP port 80 into a sensitive core zone, bridging a Dev Sandbox to a PCI zone, requesting `0.0.0.0/0` wildcards, or exceeding ephemeral TTL caps) minutes or days after submitting a request. Conversely, implementing security rules separately in frontend TypeScript, backend Python/Go, and CI scripts inevitably causes policy drift where the UI permits requests that SecOps later rejects—or worse, silently misses a guardrail.

We need a single, declarative, version-controlled Policy-as-Code rulebook that delivers sub-millisecond (`< 1ms`) interactive validation inside the Developer Portal Marketplace and CLI (`dfwctl`) while serving as the authoritative fail-closed admission gate in CI/CD and the backend orchestrator.

## Decision Drivers

- **Single Policy Source of Truth:** One Rego policy package (`enterprise.firewall.guardrails`) MUST govern browser UX validation, CLI pre-checks, backend API admission, and CI pipelines with zero duplicated rule logic.
- **Sub-Millisecond UX Latency:** Client-side evaluation MUST execute in `< 1ms` in-process without network round-trips to a remote policy daemon.
- **Fail-Closed Security Posture:** Default verdict MUST be `default allow := false`; any OPA execution or parsing error MUST reject the request with zero firewall rules generated.
- **Testable, Auditable Policy Rules:** Every guardrail MUST be covered by automated unit tests (`opa test`) and emit deterministic, human-readable violation diagnostics.

## Considered Options

- **Option 1 (Chosen): In-Process OPA WebAssembly (`policy.wasm`) + Authoritative Server-Side OPA Re-Evaluation.** Author all guardrails once in OPA Rego (`poc/aerleon_multivendor/policies/guardrails.rego`), compile to a portable `policy.wasm` binary (`OpaGuardrailEvaluator.compile_wasm()`), embed `policy.wasm` in the Developer Portal Marketplace browser bundle and CLI for `< 1ms` instant feedback, and re-evaluate the exact same signed policy bundle server-side on API submission and in CI.
- **Option 2 (Rejected): Remote OPA REST Sidecar / Centralized Policy API Only.** Call an HTTP OPA server on every UI keystroke or form submission.
- **Option 3 (Rejected): Duplicated Imperative Validation in Frontend TypeScript + Backend Python.** Code validation checks directly in React form schemas and backend service methods.
- **Option 4 (Rejected): Post-Commit CI Checks Only (No Client-Side Pre-Validation).** Let developers submit arbitrary pull requests and reject non-compliant leases only after CI runs.

## Decision Outcome

Chosen option: **Option 1 (In-Process OPA WebAssembly + Authoritative Server-Side OPA Re-Evaluation)**.

The authoritative Rego package `enterprise.firewall.guardrails` ([guardrails.rego](../../../poc/aerleon_multivendor/policies/guardrails.rego)) codifies:

- **6 Hard Deny Guardrails:**
  1. **Environment Isolation (`ENVIRONMENT_ISOLATION_VIOLATION`):** Blocks `ZONE_DEV_SANDBOX` consumers from reaching any non-sandbox provider zone.
  2. **Cleartext Protocol Ban (`CLEARTEXT_PROTOCOL_FORBIDDEN`):** Prohibits insecure ports `{80, 23, 21, 69}` toward sensitive zones (`ZONE_AZURE_PCI`, `ZONE_ONPREM_SAP_DC`, `ZONE_LEGACY_MAINFRAME`).
  3. **Blast Radius Limit (`BLAST_RADIUS_VIOLATION`):** Prohibits wildcard `0.0.0.0/0` destination CIDRs unless an authorized emergency quarantine override applies.
  4. **Sandbox TTL Ceiling (`TTL_LIMIT_EXCEEDED`):** Caps `ZONE_DEV_SANDBOX` lease duration at `<= 7` days.
  5. **Mandatory Production Change Ticket (`COMPLIANCE_ERROR`):** Requires non-empty `ticket_ref` for all non-sandbox requests unless an authorized emergency quarantine override applies.
  6. **Break-Glass RBAC & Drop-Only Quarantine (`BREAKGLASS_RBAC_VIOLATION`):** Rejects any `is_emergency_quarantine: true` request lacking server-verified `auth_context` (`verified == true`, `role in {"secops-breakglass", "soc-incident-commander"}`, non-empty `actor`), drop-only `action == "DROP"`, and an `INCIDENT-*` ticket reference (reinforced by input integrity checks and client `auth_context` stripping in `OpaGuardrailEvaluator.evaluate()`).
- **2 Allow Rules (Trust Matrix):** Auto-approves compliant intra-zone (`consumer_zone == provider_zone`) and inter-zone production (`prod_zones` to `prod_zones` with allowed `TCP`/`UDP` and non-insecure port) requests when `count(deny) == 0`.
- **Emergency Break-Glass Override (`emergency_override`):** Permits Priority-0 drop-only threat isolation workflows strictly when Guardrail 6 passes and `count(deny) == 0`.

**Break-Glass RBAC Trust Boundary (Hardened in PoC + Gate 2 IdP Integration):** `guardrails.rego` enforces **Guardrail 6 (`BREAKGLASS_RBAC_VIOLATION`)**, requiring a server-verified `auth_context` (`verified == true`, `role in {"secops-breakglass", "soc-incident-commander"}`, non-empty `actor`), drop-only `action == "DROP"`, and an `INCIDENT-*` ticket before permitting `emergency_override`. `OpaGuardrailEvaluator.evaluate()` strips any untrusted `auth_context` from raw client JSON before OPA execution so client payloads cannot spoof break-glass claims. For Gate 2 production rollout, the server-side `auth_context` argument MUST be sourced exclusively from cryptographically verified JWT/mTLS identity middleware with dual-party attestation (detailed in [State Transitions and Threats](../state_transitions_and_threats.md)).

## Pros and Cons of the Options

### Option 1: In-Process OPA WebAssembly + Authoritative Server-Side OPA Re-Evaluation

- Good, because one Rego source compiles to `policy.wasm` for `< 1ms` in-browser / in-process evaluation and executes identically in server-side CI/API gates.
- Good, because eliminating remote sidecar hops removes network latency (`15–50ms`) and sidecar availability failure modes from the developer UX path.
- Good, because `opa test` provides deterministic regression testing across every guardrail and edge case.
- Bad, because client-side `policy.wasm` can be bypassed by a malicious API caller; therefore server-side re-evaluation is mandatory and cannot be skipped.
- Bad, because policies requiring large external datasets (for example, live CMDB graphs) must either bundle compact snapshots or defer relational checks to the backend stage.

### Option 2: Remote OPA REST Sidecar Only

- Good, because policy updates propagate immediately without client bundle refreshes and can access large centralized data stores.
- Bad, because network round-trips degrade as-you-type form responsiveness and introduce an external runtime dependency for CLI offline checks.

### Option 3: Duplicated Imperative Validation in TypeScript + Python

- Good, because it uses native host languages with zero Wasm build toolchain.
- Bad, because policy drift between UI and backend is virtually guaranteed, and security auditors must inspect multiple codebases instead of one declarative Rego bundle.

### Option 4: Post-Commit CI Checks Only

- Good, because it keeps the frontend thin.
- Bad, because slow feedback cycles (minutes per PR) frustrate developers and generate noisy rejected pull requests.

## Consequences

- **Positive:** Developers receive instant `< 1ms` policy explanations inside the Developer Portal Marketplace and CLI while SecOps retains a single declarative Rego rulebook.
- **Positive:** Fail-closed execution in `OpaGuardrailEvaluator.evaluate()` ensures runtime or parse errors always return `allowed: False` and generate zero firewall rules.
- **Negative / Trade-off:** CI must build, sign, and publish `policy.wasm` artifacts alongside Rego policy releases, and clients must verify bundle checksums/versions.
- **Security Gate:** Promotion to Gate 2 Pilot requires binding the server-side `auth_context` parameter in `opa_evaluator.py` to live cryptographic JWT/mTLS middleware and dual-party incident attestation.

## Re-Check / Invalidation Triggers

Re-open and re-evaluate this ADR if ANY of the following measurable conditions occur:

1. **Bundle Size Ceiling:** Compiled `policy.wasm` (including bundled zone/port reference data) exceeds **2 MB gzipped**, degrading Developer Portal Marketplace cold-load performance.
2. **Client Latency Ceiling:** In-browser Wasm evaluation P99 latency exceeds **5 ms** on standard enterprise laptops.
3. **External Lookup Requirement:** > 25% of mandatory pre-submission guardrails require live, unbounded external database queries (such as real-time vulnerability scanner scores or full CMDB graph walks) that cannot be pre-bundled into Wasm data snapshots.
4. **Runtime Incompatibility:** The enterprise Developer Portal runtime restricts WebAssembly execution via Content Security Policy (`unsafe-wasm-eval` disallowed and `wasm-unsafe-eval` unavailable), requiring fallback to a low-latency server-side edge OPA evaluator.
