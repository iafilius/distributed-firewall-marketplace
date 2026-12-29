# enforcement-drivers Specification

## Purpose

Defines the pluggable enforcement driver framework, dynamic object compilation, and closed-loop flow telemetry verification across commercial and cloud-native firewalls.

## Requirements

### Requirement: Pluggable Enforcement Driver Interface Contract
The system SHALL define a uniform driver interface contract (`IEnforcementDriver`) enabling modular policy provisioning, dynamic object compilation, lease revocation, and telemetry inspection across heterogeneous firewall engines.

#### Scenario: Uniform Driver Dispatch
- **WHEN** a validated service subscription lease is submitted to the intent compiler
- **THEN** the compiler invokes the targeted driver's `provision_lease()` method without altering core orchestration logic

### Requirement: Illumio Core 4D RAEL Dynamic Object Compilation
The system SHALL compile declarative service subscription leases into Illumio 4D RAEL labels (Role, Application, Environment, Location) and dispatch atomic draft ruleset commits via the Illumio PCE REST API.

#### Scenario: Provisioning Scoped RuleSet on Illumio PCE
- **WHEN** a service subscription lease targets a bare-metal or physical Windows cluster workload
- **THEN** the Illumio driver generates draft service definitions, scopes consumer and provider RAEL labels, and commits the ruleset atomically to active enforcement

### Requirement: VMware NSX-T Dynamic Security Group Policy Generation
The system SHALL compile declarative service leases into VMware NSX-T distributed firewall security policies scoped to dynamic NSGroup tag membership criteria (`Applied To: NSGroup`).

#### Scenario: Dynamic NSGroup Policy Enforcement
- **WHEN** a service subscription lease targets workloads hosted on VMware ESXi hypervisors
- **THEN** the NSX-T driver creates security policies bound dynamically to VM tags, eliminating guest-level agent installations

### Requirement: Dynamic Object Workload Auto-Selection
The system SHALL automatically select the target enforcement driver by evaluating workload hosting fabric metadata retrieved from the Nautobot Single Source of Truth (SSoT).

#### Scenario: Automatic Hosting Fabric Dispatch
- **WHEN** an application provider workload is registered in Nautobot as a physical Windows host
- **THEN** the compiler automatically routes the policy execution to the Illumio driver rather than an ESXi hypervisor filter or edge firewall

### Requirement: Closed-Loop Telemetry and Reachability Verification
The system SHALL query socket flow telemetry from target enforcement drivers to verify end-to-end reachability and automate dormant lease decommissioning.

#### Scenario: Self-Service Reachability Diagnostics
- **WHEN** a developer initiates a "Test My Connection" diagnostic query for an active lease
- **THEN** the system queries the driver telemetry API and returns real-time socket connection states (ESTABLISHED, DROPPED, or DORMANT)

#### Scenario: Dormant Zombie Lease Pruning
- **WHEN** telemetry monitoring records zero active flows across a 30-day evaluation window for an active lease
- **THEN** the system marks the lease as dormant and executes automated revocation via the driver interface

### Requirement: Dual-Fabric Selection, Rollback & Active-Traffic Safety Hold
The orchestration manager SHALL select supporting East-West drivers for both consumer and provider fabrics (rolling back on partial dispatch failure), enforce a `SAFETY_HOLD_ACTIVE_TRAFFIC` circuit breaker halting revocation when live telemetry reports active packets unless `force=True`, and fall back to perimeter isolation during emergency quarantine for unsupported fabrics such as Kubernetes pods.

#### Scenario: Active-traffic circuit breaker prevents outage
- **WHEN** `revoke_lease()` is invoked on an active lease whose live telemetry reports `packets_transferred > 0` without `force=True`
- **THEN** the manager raises `ActiveTrafficSafetyHoldError` (`SAFETY_HOLD_ACTIVE_TRAFFIC`) and makes zero destructive `driver.revoke_lease()` calls

#### Scenario: Cross-fabric dual East-West dispatch and unknown lease lookup
- **WHEN** a lease spans heterogeneous fabrics (e.g. ESXi VM consumer to bare-metal provider) or telemetry is queried for an unknown lease ID
- **THEN** both consumer and provider East-West drivers plus perimeter gateway are provisioned, and unknown leases return `UNKNOWN` health without fanning out to unrelated drivers

### Requirement: Strict Driver Payload Safety & Stateful Quarantine
Each `IEnforcementDriver` implementation SHALL validate required workload fields fail-closed (rejecting missing IPs or unsupported protocols), emit environment-qualified scoped payloads (`unscoped_consumers` for cross-env Illumio rules, consumer/provider NSX-T `scope` and service objects, explicit `TEST_MODE` audit markers), and block new leases for quarantined workloads.

#### Scenario: Quarantine blocks subsequent provisioning
- **WHEN** a workload is placed under Priority-0 emergency quarantine and a new lease targeting that workload is submitted
- **THEN** the driver rejects provisioning fail-closed and reports `DROPPED` telemetry until quarantine is formally lifted
