# multivendor-firewall-orchestration Specification

## Purpose

Compiles high-level vendor-agnostic security policies and routing topologies into native East-West microsegmentation and North-South perimeter firewall configurations across VMware NSX-T, Check Point, Cisco IOS, AWS Security Groups, AWS Network Firewall, Azure NSG, Azure Firewall, and Palo Alto Networks.

## Requirements

### Requirement: Two-Tier Graph Routing Path Resolution
The system SHALL compute traversed enforcement points for any traffic flow using a graph path solver, resolving both East-West local microsegmentation and North-South perimeter routing hops without duplicate or missing enforcers.

#### Scenario: Cross-Cloud Routed Flow
- **WHEN** traffic flows between an AWS VPC workload and an Azure VNet workload
- **THEN** the system SHALL identify traversed enforcers as AWS Security Groups (East-West source), AWS Network Firewall (North-South egress), Check Point Core / Transit Router (North-South backbone), Azure Firewall (North-South ingress), and Azure NSG (East-West destination).

#### Scenario: Intra-Zone Microsegmentation Flow
- **WHEN** traffic flows between two tiers within the same zone (such as AWS Web to AWS DB or VMware Private Cloud App to DB)
- **THEN** the system SHALL select only the local East-West microsegmentation enforcement point (AWS Security Group or NSX-T DFW) and install zero rules on North-South transit firewalls.

### Requirement: Multi-Vendor Native Policy Artifact Emission
The system SHALL emit syntactically valid and platform-native configuration artifacts for all 8 target enforcement node types based on the filtered per-device policy bundle.

#### Scenario: VMware NSX-T DFW Generation
- **WHEN** rules are compiled for an NSX-T enforcement point
- **THEN** the system SHALL generate a valid NSX-T Policy API SecurityPolicy JSON payload with stateful TCP strict matching and direction attributes.

#### Scenario: Check Point mgmt_cli Generation
- **WHEN** rules are compiled for a Check Point enforcement point
- **THEN** the system SHALL generate an executable Bash script executing idempotent `mgmt_cli` commands for network objects, service objects, and access rules.

#### Scenario: Cisco IOS Extended ACL Generation
- **WHEN** rules are compiled for a Cisco IOS / IOS-XE router enforcement point
- **THEN** the system SHALL generate standard `ip access-list extended` CLI syntax with remark annotations.

#### Scenario: AWS Security Groups & Network Firewall Generation
- **WHEN** rules are compiled for AWS enforcement points
- **THEN** the system SHALL generate `AuthorizeSecurityGroupIngress` JSON for instance-level security groups and 5-tuple RuleGroup JSON for AWS Network Firewall.

#### Scenario: Azure NSG & Azure Firewall Generation
- **WHEN** rules are compiled for Azure enforcement points
- **THEN** the system SHALL generate ARM/REST SecurityRules JSON for Azure NSGs and RuleCollectionGroup JSON for Azure Firewall.

#### Scenario: Palo Alto Networks PAN-OS Generation
- **WHEN** rules are compiled for a Palo Alto Networks enforcement point
- **THEN** the system SHALL generate PAN-OS CLI `set rulebase security rules` commands with source, destination, and application/service bindings.

### Requirement: Perimeter NAT Compilation and Reverse Migration
The system SHALL compile vendor-agnostic NAT definitions (DNAT, SNAT, Static 1:1) into perimeter firewall configurations and support ingesting legacy firewall exports to recompile onto modern platforms.

#### Scenario: Check Point to NSX-T Reverse Migration
- **WHEN** an existing Check Point rulebase export JSON is ingested
- **THEN** the system SHALL parse objects and rules into the vendor-agnostic model and recompile them directly into NSX-T DFW SecurityPolicy JSON.

### Requirement: Fail-Closed Topology Routing, Global Cleanup & Scoped Filtering
The topology router SHALL install explicit `ANY -> ANY` cleanup rules across all enforcement points, return an empty path (`[]`) for disconnected or air-gapped zones, handle IPv6 safely without crashing, validate graph referential integrity, and scope multi-zone rule sources, destinations, networks, and services per traversed enforcement point.

#### Scenario: Air-gapped zones and global default-deny-all
- **WHEN** a rule spans two disconnected zones with no transit adjacency, or defines an explicit `ANY -> ANY` cleanup drop rule
- **THEN** the air-gapped flow returns `[]` without hallucinating a direct path, and `default-deny-all` is routed to all 8 enforcement points

### Requirement: Fail-Closed Exporter Safety, Multi-CIDR Groups & Negate Handling
Vendor exporters, NAT compilers, and legacy importers SHALL shell-quote Bash scripts (`shlex.quote`), emit parent address groups for multi-CIDR objects, separate ingress/egress and unique Suricata SIDs/RuleOptions in cloud targets, emit explicit `Deny` collections in Azure Firewall, fail closed on unknown actions or negated legacy rules, and preserve `original_source` and `original_service` in NAT rules.

#### Scenario: Rejecting unsafe syntax or negated import inversion
- **WHEN** a Check Point export contains `source-negate: true`, an exporter receives an unknown action, or a comment contains shell metacharacters
- **THEN** the importer and exporters fail closed or safely quote every argument so security intent is never inverted and command injection is impossible
