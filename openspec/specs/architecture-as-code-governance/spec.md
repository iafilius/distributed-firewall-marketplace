# architecture-as-code-governance Specification

## Purpose

Defines the Tier L Architecture-as-Code stack, executable contracts, deterministic capability summaries, drift/hygiene fitness functions, executive presentation standards, and continuous CI verification keeping architecture synchronized with live code.

## Requirements

### Requirement: Five-Layer Tier L Architecture-as-Code Suite
The repository SHALL maintain a vendor- and enterprise-neutral Tier L architecture suite under `docs/architecture/` comprising MADR 4.0 ADRs with rejected alternatives and measurable Re-Check / Invalidation Triggers, a 12-section `arc42` document, pure-vector PlantUML C4/DDD/Sequence diagrams, vendor-neutral ArchiMate 3.2 Open Exchange XML, and Day-2 State-Transition & STRIDE Sink maps.

#### Scenario: Architecture hygiene validation
- **WHEN** `python3 scripts/verify_architecture_drift.py` executes against `docs/architecture/`
- **THEN** all ADRs contain required MADR 4.0 headings and Re-Check Triggers, all diagram SVGs have 1:1 `.puml` parity with zero `<foreignObject>` tags, and zero `U+2194` arrows, RFC 1918 IPs, or broken relative links exist

### Requirement: Vendor-Neutral ArchiMate 3.2 Traceability Graph
The ArchiMate 3.2 Open Exchange Format XML model SHALL use only standard Open Group namespaces, attach all 5 maintenance properties (`repo_path`, `owner_role`, `adr_refs`, `lifecycle_scope`, `verification_gate`) to every core element, maintain non-overlapping sibling layout bounds, and align every `<connection>` endpoint with its referenced `<relationship>`.

#### Scenario: Semantic ArchiMate impact verification
- **WHEN** the architecture drift validator audits `docs/architecture/archimate/distributed_firewall_marketplace.archimate.xml`
- **THEN** every `repo_path` resolves on disk, every `adr_refs` token matches an existing ADR, every core element (including `ApplicationInterface`) defines all 5 properties, and every view connection endpoint matches its relationship endpoints

### Requirement: Executable JSON Schema Contracts & Sentinel Validation
The repository SHALL maintain Draft 2020-12 JSON Schema contracts under `specs/schemas/` validating networks, services, policies, NAT policies, routing topology, enforcement routing plans, and OPA request inputs using strict `_MISSING = object()` sentinel checks that never conflate omitted keys with JSON `null`.

#### Scenario: Contract conformance and negative mutation
- **WHEN** the contract test suite validates live PoC inputs and mutated payloads with missing keys or explicit `null` values
- **THEN** all live PoC fixtures pass schema validation while missing required keys, `null` fields, invalid port ranges, and leading-zero CIDRs fail loudly

### Requirement: Deterministic Status Summary & Fail-Closed Executive PDF
The repository SHALL generate a deterministic, timestamp-free `docs/architecture/status_and_capability_summary.md` verified via `--check` in CI, and compile an orphan-free A4 Executive PDF handbook (`scripts/build_architecture_pdf.py`) featuring a dark-hero cover page, per-chapter Pandoc `--id-prefix` scoping, pure-vector SVGs, and fail-closed WeasyPrint stderr checks.

#### Scenario: Deterministic summary and PDF pre-flight gate
- **WHEN** CI runs `python3 scripts/generate_status_summary.py --check` and `python3 scripts/build_architecture_pdf.py --preflight-only`
- **THEN** both gates exit 0 only when the committed summary matches live code byte-for-byte and all handbook chapters pass SVG, image, and typography hygiene checks

### Requirement: Continuous CI Fitness & Negative-Mutation Enforcement
The CI workflow (`.github/workflows/architecture-and-poc-ci.yml`) SHALL install OPA with SHA-256 checksum verification, run OPA Rego unit tests, architecture drift and deterministic status checks, PDF pre-flight checks, `pytest tests -v -W error` (including negative-mutation fitness tests), and routing-plan parity checks.

#### Scenario: CI gate execution on pull request or push
- **WHEN** changes are pushed to `main` or `master`
- **THEN** CI verifies OPA checksum integrity, passes all OPA and zero-warning pytest checks, confirms zero diff on `enforcement_routing_plan.json` after `run_demo.py`, and fails closed on any drift or regression
