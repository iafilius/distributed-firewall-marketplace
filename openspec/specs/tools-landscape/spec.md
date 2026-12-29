# tools-landscape Specification

## Purpose
Provides a comprehensive architectural taxonomy, multi-vendor support evaluation, GitOps/IaC readiness matrix, time-travel rollback analysis, and enterprise adoption guide across modern open-source and commercial NetDevOps and network automation tools.

## Requirements

### Requirement: Comprehensive 6-Layer Tooling Taxonomy
The documentation SHALL categorize all evaluated network automation and NetDevOps tools into a clear 6-layer taxonomy spanning Sources of Truth (SSoT), Intent Compilers, Pre-Flight Digital Twins, Transport Orchestrators, Physical/Virtual Target Fleets, and Observability Data Lakes.

#### Scenario: Architecture exploration and layer lookup
- **WHEN** an engineer consults the network automation landscape documentation
- **THEN** each tool is mapped to its precise functional layer with its input, output, and execution boundary explicitly defined

### Requirement: Multi-Dimensional Tool Evaluation Matrix
The system SHALL provide a multi-dimensional matrix evaluating tools across at least 10 criteria: Tool Name/Source Link, Functional Category, Programming Language/Runtime, License/Origin, Vendor/Country Neutrality, Supported Equipment Ecosystem (Cisco, Arista, Juniper, Dell SONiC, Check Point, Cloud), Underlay vs. Overlay/Firewall Scope, IaC/Desired-State Support (`state: replaced`), Time-Travel & Rollback Capabilities, and Enterprise Readiness / Scalability.

#### Scenario: Tool evaluation and capability comparison
- **WHEN** evaluating a tool such as Nautobot Golden Config, Aerleon, Batfish, or SuzieQ for production adoption
- **THEN** the matrix provides explicit ratings on vendor support, enterprise readiness, licensing, and scalability limits

### Requirement: IaC Desired-State and Time-Travel Rollback Scoring
The specification SHALL explicitly assess each tool's ability to maintain declarative desired state in Git, validate pre-flight changes mathematically without live hardware, execute point-in-time state reconstruction (time-travel), perform surgical rule reverts versus chronological rewinds, and achieve zero-backup disaster recovery rehydration.

#### Scenario: GitOps and disaster recovery evaluation
- **WHEN** auditing the GitOps compliance and disaster recovery capabilities of the toolchain
- **THEN** the documentation details how declarative state is enforced, how out-of-band drift is detected, and how full-mesh recovery is executed

### Requirement: Visual Architecture & Operating Field Diagram
The documentation SHALL provide an authoritative Mermaid source file (`docs/diagrams/network_automation_tools_taxonomy.mmd`), a compiled deterministic vector SVG, and an AI-generated dark-mode presentation graphic illustrating the complete tooling ecosystem and data flow.

#### Scenario: Diagram compilation and verification
- **WHEN** running `./scripts/render_diagrams.sh`
- **THEN** the taxonomy diagram is compiled without errors and embedded into `docs/network_automation_tools_landscape_and_matrix.md` and indexed in `docs/diagrams/README.md`
