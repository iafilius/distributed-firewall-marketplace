## Purpose
Provides multi-vendor policy intent compilation, rule optimization, declarative GitOps state reconciliation, deterministic atomic rollbacks, and legacy migration pipelines.

## Requirements

### Requirement: Declarative Multi-Vendor Intent Compilation
The platform SHALL accept abstract YAML security intent and compile it into target-specific syntax across VMware NSX-T, Check Point, Palo Alto, Cisco, AWS, Azure, and Kubernetes using Aerleon.

#### Scenario: Multi-vendor concurrent translation
- **WHEN** a declarative YAML intent file is committed
- **THEN** Aerleon compiles matching target configurations for all relevant vendors concurrently

#### Scenario: Swappable enforcement point translation
- **WHEN** a perimeter vendor is replaced (e.g. Check Point migrated to Palo Alto)
- **THEN** the compiler switches backend target generator without altering declared YAML policies

### Requirement: CIDR and Port Deduplication Optimization
The compiler SHALL automatically merge overlapping IP CIDRs, consolidate contiguous port ranges, and optimize rule lookup ordering.

#### Scenario: Rule consolidation
- **WHEN** multiple overlapping IP subnets are specified in policy definitions
- **THEN** the compiler merges them into minimal CIDR supernets to reduce firewall lookup overhead

#### Scenario: Port range optimization
- **WHEN** contiguous ports (e.g. 8080, 8081, 8082) are declared
- **THEN** the compiler consolidates them into a single port range rule

### Requirement: 1-Click Atomic Rollback and Disaster Recovery
In the event of an anomaly, the GitOps reconciler SHALL execute a deterministic 1-click atomic rollback to the previous known-good state in < 30 seconds without dropping established sessions.

#### Scenario: Single-change atomic rollback
- **WHEN** an incident commander triggers an atomic rollback for a specific change ID
- **THEN** the reconciler computes the inverse delta and restores previous policy state in < 30 seconds

#### Scenario: Full disaster recovery state rehydration
- **WHEN** a datacenter cluster undergoes total disaster recovery rebuild
- **THEN** the declarative GitOps engine rehydrates all network and firewall access rules from Git in minutes

### Requirement: 4-Stage Check Point to NSX-T Migration Pipeline
The platform SHALL execute automated migration of legacy Check Point rulebases into declarative NSX-T DFW policies through a 4-stage zero-downtime coexistence process.

#### Scenario: Dual-homed shadow audit parity
- **WHEN** compiled NSX-T policies are deployed in `AUDIT / PASS` mode during Stage 3
- **THEN** the pipeline verifies 100% flow parity between Check Point and NSX-T syslog streams before cutover

#### Scenario: Atomic appliance decommissioning
- **WHEN** Stage 4 cutover is approved
- **THEN** NSX-T DFW is set to active `ENFORCE / DROP` and 300+ Check Point VMs are safely decommissioned
