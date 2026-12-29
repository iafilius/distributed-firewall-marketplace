## Purpose
Provides self-service developer entry points, in-process policy guardrails, and two-sided service provider approval workflows.

## Requirements

### Requirement: Sub-Millisecond Pre-Commit Guardrails
The platform SHALL execute security compliance guardrails in < 1ms at the client submission boundary using in-process Open Policy Agent (OPA) WebAssembly (`.wasm`) modules.

#### Scenario: Client-side instant policy validation
- **WHEN** a developer fills out a connection request form in ServiceNow or Developer Portal Marketplace IDP
- **THEN** the in-process OPA Wasm engine validates the ports, protocols, and lease durations instantly in < 1ms before submission

#### Scenario: In-browser immediate rejection of unapproved ports
- **WHEN** a developer attempts to request plain text management protocols (e.g. Telnet, HTTP) on sensitive production tiers
- **THEN** the in-browser OPA Wasm engine immediately flags a policy violation and disables form submission

### Requirement: Dual Consumer Interface Support
The system SHALL provide unified connection request capabilities across both ServiceNow Service Catalog forms and the Developer Portal Marketplace (Backstage) Internal Developer Portal via standardized REST/GraphQL APIs.

#### Scenario: Submitting request via Developer Portal Marketplace IDP
- **WHEN** an engineer submits a declarative connection intent via Developer Portal Marketplace IDP
- **THEN** the system ingests the request into the GitOps pipeline and links the transaction to ServiceNow CMDB

#### Scenario: Submitting request via ServiceNow Catalog
- **WHEN** an operator submits an access change through standard corporate ServiceNow forms
- **THEN** the form forwards structured JSON payload to the GitOps webhook reconciler

### Requirement: Two-Sided Service Provider Handshake
Access requests to target application services SHALL automatically initiate an asynchronous verification and approval loop with the registered destination service owner in the SSoT.

#### Scenario: Provider owner consent workflow
- **WHEN** a consumer requests access to a restricted backend service
- **THEN** an automated approval notification is dispatched to the service owner before the rule is compiled

#### Scenario: Automated approval for intra-workload traffic
- **WHEN** a workload requests communication within its own registered application domain
- **THEN** the system auto-approves the request based on verified ownership metadata in Nautobot

### Requirement: Productized Service Publishing & 1-Click Subscription
The platform SHALL allow service owners to publish discrete application service products with defined ports and security tiers, and allow consumer applications to subscribe with 1-click without declaring low-level IP firewall rules.

#### Scenario: Service publishing to Developer Portal Marketplace catalog
- **WHEN** a service owner registers a new application service contract in Developer Portal Marketplace IDP
- **THEN** the service is published to the marketplace catalog with backing dynamic workload tags and Zero-Trust guardrails

#### Scenario: 1-Click subscription with automatic rule derivation
- **WHEN** a consumer application registers a subscription to a published service
- **THEN** the platform automatically derives, compiles, and deploys all necessary firewall rules across fleet enforcement points with zero consumer rule management

### Requirement: Fail-Closed Rego Input Integrity & Drop-Only Break-Glass RBAC
The OPA admission policy and evaluator SHALL validate zones, field types, integer ports (`1..65535`), TTLs (`1..365`), bidirectional Sandbox isolation, production cleartext bans, and CIDR prefix limits on both source and destination, while stripping client-supplied `auth_context` and gating emergency break-glass strictly to verified RBAC roles with `action == "DROP"` and `INCIDENT-*` tickets.

#### Scenario: Rejecting spoofed or non-DROP break-glass requests
- **WHEN** a caller submits `is_emergency_quarantine: true` with a client-injected `auth_context`, unauthorized role, missing `INCIDENT-*` ticket, or `action != "DROP"`
- **THEN** the evaluator strips the untrusted `auth_context` and OPA rejects the request with `BREAKGLASS_RBAC_VIOLATION` (`allowed: false`, `emergency_override: false`)

#### Scenario: Relative-path WebAssembly compilation hygiene
- **WHEN** `OpaGuardrailEvaluator.compile_wasm()` builds `policy.wasm` and `guardrails_bundle.tar.gz`
- **THEN** OPA compiles from a relative policy path so zero local workstation paths are embedded in the binary artifacts
