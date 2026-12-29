# Architecture Status & Capability Summary

> **Deterministic Artifact:** Generated automatically from live repository code, schemas, specs, and architecture artifacts by `scripts/generate_status_summary.py --write`.
> Verified in CI via `scripts/generate_status_summary.py --check`. Zero timestamps or dirty git SHAs are committed here; live gate execution timings belong exclusively in gitignored `dist/docs/live_gate_snapshot.md`.

## 1. Live Capability Inventory Snapshot

| Architecture Layer / Dimension | Live Count | Source Location |
| :--- | :---: | :--- |
| MADR 4.0 Architecture Decision Records | 7 | `docs/architecture/adr/ADR-*.md` |
| Pure-Vector PlantUML Diagrams | 9 | `docs/architecture/**/*.puml` |
| ArchiMate 3.2 Open Exchange XML Models | 1 | `docs/architecture/archimate/*.xml` |
| OpenSpec Capability Specifications | 12 | `openspec/specs/*/spec.md` |
| Executable JSON Schemas (Draft 2020-12) | 7 | `specs/schemas/*.json` |
| OPA Rego Hard-Deny Guardrails | 20 | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Pluggable Enforcement Drivers (`IEnforcementDriver`) | 3 | `poc/aerleon_multivendor/src/drivers/` |
| Multi-Vendor Exporter Modules | 6 | `poc/aerleon_multivendor/src/{aws,azure,checkpoint,cisco,nsxt,paloalto}_exporter.py` |
| Targeted Enforcement Platforms | 8 | `poc/aerleon_multivendor/data/routing_topology.json` |

## 2. Multi-Vendor Policy Exporters (6 Modules / 8 Platforms)

| Exporter Module | Target Platforms | Topology Enforcement Points | Status |
| :--- | :--- | :--- | :---: |
| `poc/aerleon_multivendor/src/aws_exporter.py` | `AWS_SECURITY_GROUP`, `AWS_NETWORK_FIREWALL` | `aws-network-firewall-eu (NORTH_SOUTH)`, `aws-nsg-billing (EAST_WEST)` | Implemented |
| `poc/aerleon_multivendor/src/azure_exporter.py` | `AZURE_NSG`, `AZURE_FIREWALL` | `azure-firewall-eu (NORTH_SOUTH)`, `azure-nsg-payment (EAST_WEST)` | Implemented |
| `poc/aerleon_multivendor/src/checkpoint_exporter.py` | `CHECKPOINT` | `checkpoint-core-eu (NORTH_SOUTH)` | Implemented |
| `poc/aerleon_multivendor/src/cisco_exporter.py` | `CISCO_IOS` | `cisco-core-router (NORTH_SOUTH)` | Implemented |
| `poc/aerleon_multivendor/src/nsxt_exporter.py` | `VMWARE_NSXT` | `nsxt-dfw-overlay (EAST_WEST)` | Implemented |
| `poc/aerleon_multivendor/src/paloalto_exporter.py` | `PALO_ALTO` | `paloalto-us-east (NORTH_SOUTH)` | Implemented |

## 3. Pluggable Enforcement Drivers (`IEnforcementDriver`)

| Driver ID | Class | Supported Fabrics | Implementation |
| :--- | :--- | :--- | :--- |
| `aerleon-perimeter` | `AerleonPerimeterDriver` | `CLOUD_VPC, PERIMETER_GATEWAY` | `poc/aerleon_multivendor/src/drivers/aerleon.py` |
| `illumio-core` | `IllumioDriver` | `BARE_METAL` | `poc/aerleon_multivendor/src/drivers/illumio.py` |
| `nsxt-dfw` | `NsxtDfwDriver` | `ESXI_VM` | `poc/aerleon_multivendor/src/drivers/nsxt.py` |

## 4. OPA Rego Governance Guardrails

| Guardrail Rule | Violation Code | Source |
| :--- | :--- | :--- |
| Deny Rule #1: INVALID_ZONE | `INVALID_ZONE` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Deny Rule #2: INVALID_ZONE | `INVALID_ZONE` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Deny Rule #3: MISSING_REQUIRED_FIELD | `MISSING_REQUIRED_FIELD` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Deny Rule #4: MISSING_REQUIRED_FIELD | `MISSING_REQUIRED_FIELD` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Deny Rule #5: INVALID_FIELD_TYPE | `INVALID_FIELD_TYPE` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Deny Rule #6: INVALID_ACTION | `INVALID_ACTION` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Deny Rule #7: INVALID_PROTOCOL | `INVALID_PROTOCOL` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Deny Rule #8: INVALID_PROTOCOL | `INVALID_PROTOCOL` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Deny Rule #9: INVALID_PORT | `INVALID_PORT` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Deny Rule #10: INVALID_PORT | `INVALID_PORT` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Deny Rule #11: INVALID_TTL | `INVALID_TTL` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Deny Rule #12: INVALID_CIDR | `INVALID_CIDR` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Deny Rule #13: INVALID_CIDR | `INVALID_CIDR` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Guardrail 1: Environment Isolation (Bidirectional Sandbox <-> Production/PCI Isolation) | `ENVIRONMENT_ISOLATION_VIOLATION` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Guardrail 2: Ban Cleartext / Insecure Protocols Across All Production Zones | `CLEARTEXT_PROTOCOL_FORBIDDEN` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Guardrail 3: Blast Radius Limit (Overly Broad Source or Destination CIDRs) | `BLAST_RADIUS_VIOLATION` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Deny Rule #17: BLAST_RADIUS_VIOLATION | `BLAST_RADIUS_VIOLATION` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Guardrail 4: Ephemeral TTL Lease Duration Limit for Sandbox | `TTL_LIMIT_EXCEEDED` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Guardrail 5: Production leases must have a valid Ticket Reference | `COMPLIANCE_ERROR` | `poc/aerleon_multivendor/policies/guardrails.rego` |
| Guardrail 6: Emergency Break-Glass RBAC & Drop-Only Quarantine Enforcement | `BREAKGLASS_RBAC_VIOLATION` | `poc/aerleon_multivendor/policies/guardrails.rego` |

## 5. Executable Contract Schemas (JSON Schema Draft 2020-12)

| Schema File | Contract Title |
| :--- | :--- |
| `specs/schemas/enforcement_routing_plan.schema.json` | Two-Tier Enforcement Routing Plan |
| `specs/schemas/nat_policies.schema.json` | Platform-Agnostic Perimeter NAT Policy Definitions |
| `specs/schemas/networks.schema.json` | Platform-Agnostic Network Definitions (Aerleon Compatible) |
| `specs/schemas/opa_request_input.schema.json` | OPA Guardrail Self-Service Connectivity Request Input |
| `specs/schemas/policies.schema.json` | Platform-Agnostic Firewall Access Policies (Aerleon Compatible) |
| `specs/schemas/routing_topology.schema.json` | Enterprise Multi-Cloud Routing Topology Graph |
| `specs/schemas/services.schema.json` | Platform-Agnostic Service Definitions (Aerleon Compatible) |

## 6. OpenSpec Capability Specifications

- `architecture-as-code-governance` (`openspec/specs/architecture-as-code-governance/spec.md`)
- `configuration-management` (`openspec/specs/configuration-management/spec.md`)
- `data-management-ssot` (`openspec/specs/data-management-ssot/spec.md`)
- `enforcement-drivers` (`openspec/specs/enforcement-drivers/spec.md`)
- `human-business-interaction` (`openspec/specs/human-business-interaction/spec.md`)
- `multivendor-firewall-orchestration` (`openspec/specs/multivendor-firewall-orchestration/spec.md`)
- `network-firewall-infrastructure` (`openspec/specs/network-firewall-infrastructure/spec.md`)
- `publication-engine` (`openspec/specs/publication-engine/spec.md`)
- `tools-landscape` (`openspec/specs/tools-landscape/spec.md`)
- `universal-firewall-marketplace-whitepaper` (`openspec/specs/universal-firewall-marketplace-whitepaper/spec.md`)
- `verification-testing` (`openspec/specs/verification-testing/spec.md`)
- `visibility-telemetry` (`openspec/specs/visibility-telemetry/spec.md`)

## 7. Architecture Decision Records (MADR 4.0)

| ADR ID | Title | Status | File |
| :--- | :--- | :---: | :--- |
| `ADR-001` | ADR-001: Composable Open-Source Control Plane over Monolithic Commercial NSPM | Accepted | `docs/architecture/adr/ADR-001-composable-oss-over-monolithic-nspm.md` |
| `ADR-002` | ADR-002: Two-Tier Topology Routing Solver for Zero-Waste Rule Placement | Accepted | `docs/architecture/adr/ADR-002-two-tier-topology-routing-solver.md` |
| `ADR-003` | ADR-003: In-Process OPA WebAssembly Guardrails with Authoritative Server Verification | Accepted | `docs/architecture/adr/ADR-003-in-process-opa-wasm-guardrails.md` |
| `ADR-004` | ADR-004: Pluggable `IEnforcementDriver` Contract and SSoT-Driven Dynamic Auto-Selection | Accepted | `docs/architecture/adr/ADR-004-pluggable-enforcement-driver-contract.md` |
| `ADR-005` | ADR-005: Productized Ephemeral Service Subscription Leases over Raw IP-to-IP Tickets | Accepted | `docs/architecture/adr/ADR-005-service-product-leases-over-raw-ip-tickets.md` |
| `ADR-006` | ADR-006: Offline Batfish Digital Twin Pre-Flight Verification and Non-Destructive GitOps Reconciliation | Accepted | `docs/architecture/adr/ADR-006-batfish-digital-twin-and-gitops-reconciliation.md` |
| `ADR-007` | ADR-007: Single-Source Multi-Target Airlock Publication and Fail-Closed Zero-Leak Sanitization | Accepted | `docs/architecture/adr/ADR-007-multi-target-airlock-publication-sanitization.md` |

## 8. Pure-Vector Diagrams & ArchiMate 3.2 Models

### PlantUML / SVG Diagrams

| Source `.puml` | SVG Rendering Status |
| :--- | :--- |
| `docs/architecture/archimate/views/view_01_operating_model.puml` | Present (pure-vector) |
| `docs/architecture/archimate/views/view_02_application_landscape.puml` | Present (pure-vector) |
| `docs/architecture/archimate/views/view_03_technology_and_roadmap.puml` | Present (pure-vector) |
| `docs/architecture/diagrams/c4/c4_l1_system_context.puml` | Present (pure-vector) |
| `docs/architecture/diagrams/c4/c4_l2_containers.puml` | Present (pure-vector) |
| `docs/architecture/diagrams/c4/c4_l3_components.puml` | Present (pure-vector) |
| `docs/architecture/diagrams/c4/ddd_bounded_contexts.puml` | Present (pure-vector) |
| `docs/architecture/diagrams/sequences/seq_day2_drift_and_quarantine.puml` | Present (pure-vector) |
| `docs/architecture/diagrams/sequences/seq_lease_request_and_provision.puml` | Present (pure-vector) |

### ArchiMate 3.2 Open Exchange XML Models

| Model File | Elements | Relationships | Views |
| :--- | :---: | :---: | :---: |
| `docs/architecture/archimate/distributed_firewall_marketplace.archimate.xml` | 45 | 47 | 4 |
