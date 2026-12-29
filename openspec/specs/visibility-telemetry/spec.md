## Purpose
Provides end-to-end stateful flow telemetry, rate-limited drop monitoring, SIEM integration, and automated DORA/Financial Regulator audit binder generation.

## Requirements

### Requirement: Stateful Connection Lifecycle Telemetry
The logging pipeline SHALL capture connection lifecycle events (Session Open on initial `SYN`, Session Close on `FIN/RST` with duration and byte counts).

#### Scenario: Forensic session lifecycle logging
- **WHEN** a stateful connection opens and subsequently closes
- **THEN** the firewall emits RFC 5424 structured syslog events with complete session duration and throughput metrics

#### Scenario: Active flow telemetry inspection
- **WHEN** security operators query a live connection flow
- **THEN** the telemetry pipeline provides precise start timestamp, packet counts, and byte counters

### Requirement: Rate-Limited Drop Alarming
Explicit and catch-all drop logs SHALL be rate-limited and enriched with structured audit tags (`tag="PCI_DB_ALLOW"`) before export to enterprise SIEM platforms (Splunk / Datadog).

#### Scenario: Drop flood mitigation
- **WHEN** a high-volume port scan triggers thousands of drop events
- **THEN** the logging pipeline rate-limits the syslog stream to prevent SIEM buffer exhaustion

#### Scenario: Forensic tag enrichment
- **WHEN** a packet is evaluated by a rule
- **THEN** the emitted log carries the exact Git policy commit tag and ServiceNow change ID

### Requirement: Continuous DORA Compliance Binder Generation
The system SHALL generate automated, tamper-proof compliance binders with cryptographic commit signatures, meeting DORA Article 11 and Financial Regulator supervisory requirements.

#### Scenario: Automated audit reporting
- **WHEN** compliance auditors request change records for a reporting period
- **THEN** the platform exports an immutable audit ledger linking ServiceNow ticket IDs to Git commit hashes and live device rules

#### Scenario: Regulatory compliance proof export
- **WHEN** Financial Regulator supervisors audit change management procedures
- **THEN** the binder proves that 100% of deployed rules originated from approved pull requests
