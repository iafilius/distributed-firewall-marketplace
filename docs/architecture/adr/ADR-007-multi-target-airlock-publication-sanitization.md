# ADR-007: Single-Source Multi-Target Airlock Publication and Fail-Closed Zero-Leak Sanitization

- Status: Accepted
- Date: 2026-12-29
- Deciders: Principal Architecture, Information Security / Data Loss Prevention, Open-Source Governance
- Related Artifacts: [publication-engine spec](../../../openspec/specs/publication-engine/spec.md), [verify_architecture_drift.py](../../../scripts/verify_architecture_drift.py), [State Transitions and Threats](../state_transitions_and_threats.md)

## Context and Problem Statement

The Distributed Firewall Marketplace architecture serves two distinct audiences from one engineering codebase:

1. **Internal Enterprise Stakeholders:** Architecture Review Boards, SecOps, NetOps, and platform squads requiring full operational context for internal adoption.
2. **External / Open-Source & Community Stakeholders:** Public GitHub repositories, open-source community contributors, technical publications (Dev.to, Medium), and vendor-neutral Architecture-as-Code reference handbooks.

Maintaining two manually edited documentation and PoC trees leads to immediate divergence and high leakage risk. Conversely, publishing directly from an internal working repository risks leaking proprietary corporate identifiers, internal portal names, internal on-call chat channels, private RFC 1918 lab topology ranges, workstation filesystem paths, or corporate-branded image watermarks.

## Decision Drivers

- **Single Source of Truth (SSoT):** Master specifications, runnable PoC code, Architecture-as-Code artifacts, and diagrams MUST live in one workspace and flow downstream through deterministic automated exporters.
- **Fail-Closed Zero-Leak Guarantee:** Public exports and Architecture-as-Code suites MUST automatically scan every emitted text, Markdown, JSON, YAML, Rego, Mermaid, SVG, and XML artifact and fail with a non-zero exit code on ANY forbidden corporate identifier, credential pattern, workstation path, or private RFC 1918 lab range.
- **Standards-Compliant Documentation Addressing:** All public-facing architecture documentation, schemas, and examples MUST strictly use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- **Pure-Vector Print & PDF Fidelity:** Exported architecture diagrams MUST be compiled as pure-vector SVGs with zero `<foreignObject>` HTML tags and zero WeasyPrint-unsafe Unicode `U+2194` characters so executive A4 PDFs render identically offline.

## Considered Options

- **Option 1 (Chosen): Single-Source Multi-Target Airlock Publication Engine with Fail-Closed Zero-Leak Gates.** Use a declarative multi-target exporter (`scripts/export_publications.py`, specified in [publication-engine/spec.md](../../../openspec/specs/publication-engine/spec.md)) supporting 7 target profiles (public/internal Git repositories, Dev.to articles, Medium launch packages) backed by automated regex sanitization, selective asset bundling, generic public watermarks, and a fail-closed post-export zero-leak scanner—reinforced for the `docs/architecture/` Tier L suite by [verify_architecture_drift.py](../../../scripts/verify_architecture_drift.py) which mandates 100% enterprise-neutral authoring at the source.
- **Option 2 (Rejected): Maintain Separate Manual Public and Private Forks.** Copy files by hand into a separate public repository and scrub corporate terms manually before each release.
- **Option 3 (Rejected): Publish Everything Publicly Without an Airlock or Sanitization Pipeline.** Rely solely on author discipline during code reviews without automated regex/IP/leak gates.
- **Option 4 (Rejected): Keep All Architecture and PoC Code Strictly Closed-Source Internal.** Forfeit open-source community feedback, industry peer review, and portable vendor-neutral reference artifacts.

## Decision Outcome

Chosen option: **Option 1 (Single-Source Multi-Target Airlock Publication Engine with Fail-Closed Zero-Leak Gates)**.

Two complementary controls enforce hygiene end-to-end:

1. **Source-Level Enterprise-Neutrality for Tier L Architecture-as-Code (`docs/architecture/`, `diagrams/`, `archimate/`, `specs/schemas/`):** Every Tier L architecture artifact is authored 100% vendor-neutral and public-safe from day one—using generic roles ("Developer Portal Marketplace", "Zero-Trust Compliance Baseline", "Financial Regulator") and RFC 5737 documentation CIDRs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)—and verified continuously by [verify_architecture_drift.py](../../../scripts/verify_architecture_drift.py).
2. **Automated Airlock Exporter (`scripts/export_publications.py`):** When exporting the broader multi-audience documentation set and runnable PoC to `published/`, the exporter applies `PUBLIC_SANITIZATION_RULES`, strips bytecode caches (`__pycache__`, `*.pyc`, `.DS_Store`), bundles only referenced assets with generic public watermarks, initializes clean standalone Git repositories, and executes a fail-closed post-export scan against `FORBIDDEN_PUBLIC_REGEX` that exits non-zero on any match.

## Pros and Cons of the Options

### Option 1: Single-Source Airlock Publication + Fail-Closed Zero-Leak Gates

- Good, because deterministic automation eliminates human copy-paste mistakes and proves zero-leak compliance before every push.
- Good, because selective asset resolution keeps exported repositories clean and self-contained without unused files.
- Good, because authoring `docs/architecture/` natively enterprise-neutral means the entire Tier L ARB/PDF handbook can be shared internally OR externally without destructive regex rewrites.
- Bad, because regex sanitization on legacy internal documents can miss novel internal codenames unless `FORBIDDEN_PUBLIC_REGEX` and negative-mutation tests are maintained alongside new terminology.

### Option 2: Separate Manual Public and Private Forks

- Good, because public and private narratives can diverge freely.
- Bad, because dual maintenance rapidly causes severe code/doc drift and carries a high probability of accidental internal identifier leaks during manual cherry-picks.

### Option 3: Author Discipline Only (No Automated Gates)

- Good, because it requires zero build scripting.
- Bad, because manual reviews consistently miss subtle leaks inside SVGs, JSON fixtures, commit diffs, or image watermarks.

### Option 4: Strictly Closed-Source Internal Only

- Good, because it eliminates external leak risk completely.
- Bad, because it sacrifices open-source ecosystem alignment, recruitment/thought-leadership value, and vendor-neutral portability across peer organizations.

## Consequences

- **Positive:** Guarantees zero corporate identifiers, zero private RFC 1918 lab IP leaks, zero local workstation paths, and zero PDF rendering defects across all Tier L architecture artifacts and exported public targets.
- **Positive:** Keeps runnable PoC repositories (`published/public-distributed-firewall-marketplace`) self-contained and immediately executable by external reviewers.
- **Negative / Trade-off:** Adds a mandatory CI check step (`verify_architecture_drift.py` + post-export zero-leak verification) to every documentation and architecture PR.
- **Hygiene Remediation Backlog:** Legacy PoC sample files in `poc/aerleon_multivendor/policies/` and `poc/aerleon_multivendor/data/routing_topology.json` retain illustrative private lab CIDRs; `scripts/export_publications.py` rewrites prose documentation to RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `include_prose_ips=True`) while keeping PoC CIDR fixtures coherent (`include_prose_ips=False`) so runnable topology demonstrations remain consistent until future PoC fixture refreshes migrate natively to RFC 5737.

## Re-Check / Invalidation Triggers

Re-open and re-evaluate this ADR if ANY of the following measurable conditions occur:

1. **Zero-Leak Escape Event:** Even **1** forbidden corporate identifier, internal handle, credential string, or unredacted private topology IP escapes into a public repository or published article (triggers immediate airlock freeze, rule audit, and expansion of negative-mutation test fixtures).
2. **Semantic Corruption from Regex Rewriting:** Automated regex sanitization breaks valid technical syntax (for example, corrupting code identifiers, URLs, or JSON keys) in more than 2 consecutive exports (requires replacing regex substitution with structured AST/template parameterization).
3. **Permanent Product Split:** Internal enterprise platform customizations diverge by more than **40%** from the public reference blueprint (requires splitting internal operational overlays into a separate private Git repository that imports the public blueprint as an upstream read-only dependency).
4. **PDF/Rendering Pipeline Change:** Executive publication moves off Pandoc + WeasyPrint pure-vector SVGs to a different rendering engine (requires re-verifying typography, font glyph coverage, and SVG embedding invariants).
