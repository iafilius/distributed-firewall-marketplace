## Purpose
Provides offline mathematical reachability simulation, Day-2 on-demand incident triaging, and continuous compliance verification before applying changes to live network and firewall infrastructure.

## Requirements

### Requirement: Pre-Flight Mathematical AST Simulation
Every proposed network or security change SHALL undergo offline simulation in Batfish against active device configurations, routing tables, and proposed policy deltas prior to live deployment.

#### Scenario: Offline pre-flight simulation
- **WHEN** a pull request containing network policy changes is submitted
- **THEN** Batfish parses the AST and verifies reachability in < 15 seconds without live packet injection

#### Scenario: Routing table delta verification
- **WHEN** a routing change or BGP prefix announcement delta is proposed
- **THEN** Batfish calculates all route propagation effects across spine-leaf fabrics and warns of potential blackholes

### Requirement: Zero-Outage and Shadow Rule Prevention
The verification engine SHALL formally prove reachability assertions, detect shadowed or redundant rules, and prevent unintended network leaks or route blackholes.

#### Scenario: Shadow rule rejection
- **WHEN** a proposed rule is fully shadowed by a prior broad allow rule
- **THEN** the pipeline halts and returns an error highlighting the redundant rule

#### Scenario: Isolation assertion check
- **WHEN** a change inadvertently opens connectivity between isolated tenant VRFs
- **THEN** the formal verification check fails and prevents Git merge

### Requirement: Continuous Zero-Trust Compliance Auditing
The pipeline SHALL automatically evaluate proposed changes against Enterprise Cyber Risk & Regulatory (Zero-Trust) baselines, preventing non-compliant security postures from entering production.

#### Scenario: Zero-Trust guardrail enforcement
- **WHEN** an unapproved management port is requested without encryption
- **THEN** the Zero-Trust compliance engine flags a policy violation and rejects deployment

#### Scenario: Corporate baseline rule inheritance
- **WHEN** any application rule is evaluated
- **THEN** the verifier checks that corporate DNS, NTP, and Active Directory baselines are preserved

### Requirement: Day-2 On-Demand Reachability Triaging
The verification engine SHALL provide sub-3-second mathematical reachability queries for SecOps incident triaging, diagnosing whether dropped flows are caused by firewall policy or routing state.

#### Scenario: Instant reachability diagnosis
- **WHEN** an on-call engineer queries `batfish query reachability --src <SRC> --dst <DST> --port <PORT>`
- **THEN** Batfish returns the exact rejecting rule ID, matching security group, and underlying cause in < 3 seconds

#### Scenario: Cross-domain path assertion
- **WHEN** connectivity is tested between a Kubernetes pod and an on-premises database VM
- **THEN** Batfish simulates the end-to-end path across Cilium eBPF, transit underlay, and NSX-T DFW
