# ADR-005: Productized Ephemeral Service Subscription Leases over Raw IP-to-IP Tickets

- Status: Accepted
- Date: 2026-12-29
- Deciders: Platform Product Management, Enterprise Security Architecture, Developer Experience, SecOps
- Related Artifacts: [base.py](../../../poc/aerleon_multivendor/src/drivers/base.py), [telemetry.py](../../../poc/aerleon_multivendor/src/drivers/telemetry.py), [human-business-interaction spec](../../../openspec/specs/human-business-interaction/spec.md), [State Transitions and Threats](../state_transitions_and_threats.md)

## Context and Problem Statement

Traditional firewall change management forces developers to submit raw IP-to-IP change tickets (`Source IP -> Destination IP:Port`). Over 3 to 5 years, this model produces three systemic failures:

1. **Rule Fear and Zombie Accumulation:** Tickets rarely bind firewall rules to an authoritative application owner or expiration schedule. When an application scales down or retires, SecOps cannot safely delete legacy IP rules for fear of triggering an unpredicted production outage.
2. **Client Churn on Infrastructure Scaling:** Whenever a provider service adds VMs, migrates subnets, or reschedules Kubernetes pods, every downstream consumer must file new tickets to update static destination IPs.
3. **Opaque Business Intent:** Auditors reviewing raw IP ACLs cannot determine which business capability authorized the flow, who approved it, or whether the flow is still actively used.

The platform must replace raw IP-to-IP tickets with an application-centric connectivity abstraction that binds lifecycle, ownership, consent, and automated decommissioning into a single declarative domain aggregate.

## Decision Drivers

- **Application-Identity First:** Developers MUST subscribe to named service products (for example, `policy-database:1433` or `payment-gateway:8443`), never raw IP addresses or CIDRs.
- **Two-Sided Ownership Consent:** Both the consumer squad and the provider service owner MUST consent to a subscription, establishing clear accountability for least-privilege access.
- **Bounded Ephemeral Lifecycles:** Every connectivity grant MUST carry an explicit Time-to-Live (`duration_days`, capped at `<= 7` days for `ZONE_DEV_SANDBOX` by Guardrail 4 in [guardrails.rego](../../../poc/aerleon_multivendor/policies/guardrails.rego), typically `90` days for production).
- **Zero-Outage Automated Pruning:** Expiring or 30-day dormant leases MUST be audited against live socket telemetry before deletion; if live production traffic is still detected, deletion MUST halt automatically via an active-flow circuit breaker (`SAFETY_HOLD_ACTIVE_TRAFFIC`).

## Considered Options

- **Option 1 (Chosen): Productized Ephemeral Service Subscription Leases (`ServiceSubscriptionLease`).** Service owners publish discrete service contracts into the Developer Portal Marketplace (Backstage / ServiceNow / CLI `dfwctl`). Consumers request a `ServiceSubscriptionLease` referencing `(consumer_app_id, consumer_env, provider_app_id, provider_env, port, protocol, compliance_tier, duration_days)`. Firewall rules across all 8 enforcement targets are 100% derived artifacts compiled from active leases and Nautobot SSoT dynamic tags. Leases auto-renew upon attestation or auto-prune after 30 days of verified zero traffic, protected by `SAFETY_HOLD_ACTIVE_TRAFFIC`.
- **Option 2 (Rejected): Automated Raw IP-to-IP Ticket Fulfillment.** Keep traditional IP-to-IP ITSM forms and simply automate the API push to firewalls.
- **Option 3 (Rejected): Permanent Application-to-Application Rules (No TTL / No Dormant Pruning).** Adopt application identity tags but grant perpetual connectivity without lease expiration or telemetry-backed pruning.
- **Option 4 (Rejected): Hard-Delete Leases Immediately on TTL Expiry Without Telemetry Check.** Automatically remove firewall rules the instant `duration_days` elapses, regardless of whether production traffic is still active.

## Decision Outcome

Chosen option: **Option 1 (Productized Ephemeral Service Subscription Leases)**.

In this model, **business connectivity intent is the only human-authored artifact**; firewall rules are purely derived, reproducible outputs:

- **Domain Aggregate (`base.py`):** `ServiceSubscriptionLease` binds `lease_id`, `consumer_app_id`, `consumer_env`, `provider_app_id`, `provider_env`, `port`, `protocol`, `compliance_tier`, and `duration_days`.
- **Zero Consumer Churn on Scaling:** Because `NautobotSSoTResolver` resolves `app_id:environment` into dynamic workload tags (`nsxt_tag`, 4D `rael_labels`, or cloud SG tags), scaling a provider service updates target group membership in `< 5 seconds` without touching consumer leases.
- **Closed-Loop Dormant Pruning (`telemetry.py`):** `TelemetryEngine.audit_dormant_leases(leases, inactivity_days=30)` polls every enforcing driver via `query_telemetry()` and flags zero-traffic leases as `DORMANT` candidates for safe revocation.
- **Active-Flow Circuit Breaker:** Before any revocation or TTL expiry commits to enforcement datapaths, the lifecycle engine verifies live flow telemetry. If `packets_transferred > 0` within the active guard window, the lease transitions to `SAFETY_HOLD_ACTIVE_TRAFFIC` instead of deleting rules, alerting the service owner to renew or complete migration cutover (modeled in [State Transitions and Threats](../state_transitions_and_threats.md)).

## Pros and Cons of the Options

### Option 1: Productized Ephemeral Service Subscription Leases

- Good, because it permanently eliminates "Rule Fear" by pairing mandatory TTLs with telemetry-verified safe pruning.
- Good, because every derived firewall rule carries a traceable `lease_id` tag (`tag: lease.lease_id` in NSX-T, `ruleset-lease-<id>` in Illumio, comment metadata in Aerleon) for instant compliance binder synthesis.
- Good, because provider scaling never triggers consumer change tickets.
- Bad, because it requires onboarding application catalogs and workload tags into Nautobot SSoT before squads can migrate off legacy IP tickets.

### Option 2: Automated Raw IP-to-IP Ticket Fulfillment

- Good, because it requires no cultural change in how developers submit firewall requests.
- Bad, because IP addresses rot rapidly in cloud/container estates, perpetuating massive zombie rulebases and audit opacity.

### Option 3: Permanent Application-to-Application Rules (No TTL)

- Good, because teams never have to renew leases.
- Bad, because decommissioned microservices and temporary integration flows retain permanent lateral-movement pathways, violating Zero-Trust least-privilege principles (NIST SP 800-207).

### Option 4: Hard-Delete on TTL Expiry Without Telemetry Check

- Good, because expired rules are guaranteed to vanish on schedule.
- Bad, because a missed renewal email for a critical billing or payment lease causes an immediate, avoidable P1 production outage, destroying organizational trust in automation.

## Consequences

- **Positive:** Reduces developer provisioning lead time from multi-week ticket queues to `< 60 seconds` for OPA-compliant leases while maintaining continuous least-privilege hygiene.
- **Positive:** Eliminates manual rule cleanups through automated 30-day zero-traffic audits (`TelemetryEngine.audit_dormant_leases`).
- **Negative / Trade-off:** Requires reliable flow telemetry collection across all enforcing platforms (NSX-T flow logs, Illumio Illumination, VPC Flow Logs, Cilium Hubble) so active-flow circuit breakers never produce false-negative zero-traffic readings.
- **Migration Bridge:** Legacy non-cataloged Check Point rules are onboarded incrementally via `CheckPointImporter` -> agnostic YAML -> shadow validation -> lease adoption rather than forcing a big-bang cutover.

## Re-Check / Invalidation Triggers

Re-open and re-evaluate this ADR if ANY of the following measurable conditions occur:

1. **Telemetry Blind-Spot Threshold:** Verified flow-telemetry coverage drops below **95%** of production enforcement points (making `SAFETY_HOLD_ACTIVE_TRAFFIC` unreliable; requires pausing automated TTL pruning on uncovered zones and switching to manual attestation).
2. **Renewal Fatigue Alert:** Auto-renewal failure or `SAFETY_HOLD_ACTIVE_TRAFFIC` escalations affect more than **15%** of active production leases per quarter (requires tuning default production TTLs or enabling automated attestation tied to CI/CD deployment signals).
3. **Legacy Exception Sprawl:** Uncataloged legacy workloads (appliances, mainframes, third-party SaaS) still account for more than **25%** of total change volume 6 months after Gate 3 production waves (requires adding a dedicated External Endpoint Proxy Contract schema rather than falling back to ad-hoc IP tickets).
4. **Provider Onboarding Friction:** Registering a new service product in the Developer Portal Marketplace takes longer than **15 minutes** end-to-end, slowing squad adoption.
