# ADR-002: Two-Tier Topology Routing Solver for Zero-Waste Rule Placement

- Status: Accepted
- Date: 2026-12-29
- Deciders: Network Architecture, Cloud Security Engineering, Platform Engineering
- Related Artifacts: [topology_router.py](../../../poc/aerleon_multivendor/src/topology_router.py), [routing_topology.json](../../../poc/aerleon_multivendor/data/routing_topology.json), [migration_bridge.py](../../../poc/aerleon_multivendor/src/migration_bridge.py), [arc42 Architecture Document](../arc42_architecture.md)

## Context and Problem Statement

In a multi-cloud and hybrid data center estate spanning AWS VPCs, Azure VNets, private cloud hypervisors, corporate transit hubs, legacy data centers, and Internet DMZs, broadcasting every firewall rule to every enforcement device creates severe operational hazards:

- Hardware appliances and switch ASICs exhaust TCAM capacity with irrelevant rules.
- VMware ESXi hypervisors suffer kernel memory bloat when rules are pushed to clusters hosting unrelated workloads.
- Cloud Security Groups and NSGs hit hard cloud-provider rule quotas (for example, 60 inbound/outbound rules per AWS Security Group by default).
- Auditors cannot tell which firewalls actually enforce a given business flow.

Application developers know *which service* they need to reach, not *which physical and virtual firewalls sit along the packet path*. The control plane therefore needs a deterministic path-resolution engine that maps each abstract `PolicyRule` to the exact subset of East-West and North-South enforcement points traversed by its traffic.

## Decision Drivers

- **Zero-Waste Rule Placement:** Untraversed firewalls MUST receive zero rules for a given policy term.
- **Unified East-West and North-South Semantics:** Intra-zone flows MUST resolve strictly to local microsegmentation enforcers (such as `aws-nsg-billing`, `azure-nsg-payment`, or `nsxt-dfw-overlay`), whereas inter-zone flows MUST compose the complete chain: `Source East-West -> North-South Transit Hops -> Destination East-West`.
- **Deterministic Longest Prefix Match (LPM):** Overlapping CIDRs (for example, a `/32` host inside a `/16` zone subnet vs. `0.0.0.0/0`) MUST resolve unambiguously to the most specific security zone.
- **Fast Compile-Time Execution:** Path calculation MUST complete in milliseconds during CI compilation so per-device bundles can be filtered cleanly before vendor exporters execute.

## Considered Options

- **Option 1 (Chosen): Two-Tier Topology Routing Solver (`TopologyRouter`).** Model security zones, subnet ownership, local `east_west_enforcement`, and North-South `adjacencies` in a declarative topology graph (`routing_topology.json`). Resolve source and destination CIDRs via Longest Prefix Match (`resolve_zone_for_ip`), solve intra-zone flows directly to the local East-West enforcer, and solve inter-zone transit hops via Breadth-First Search (`find_enforcement_points_for_path`), then filter the `FirewallPolicyBundle` per target enforcement point (`filter_bundle_for_enforcement_point`).
- **Option 2 (Rejected): Global Rule Broadcast to All Enforcement Points.** Compile every `PolicyRule` in `policies.yaml` onto all 8 enforcement platforms regardless of subnet location.
- **Option 3 (Rejected): Manual Firewall Selection by Developers or SecOps.** Require ticket submitters or reviewers to manually pick target firewalls from a dropdown list.
- **Option 4 (Rejected): Live BGP/FIB Querying Inside the Compiler Loop.** Query live production routers via SSH/NETCONF during every rule compilation instead of using a declarative SSoT topology graph (paired separately with Batfish pre-flight verification).

## Decision Outcome

Chosen option: **Option 1 (Two-Tier Topology Routing Solver)**, implemented in [topology_router.py](../../../poc/aerleon_multivendor/src/topology_router.py) and driven by [routing_topology.json](../../../poc/aerleon_multivendor/data/routing_topology.json).

In the current PoC implementation, the solver models **6 security zones** (`aws-eu-west-vpc`, `azure-westeurope-vnet`, `frankfurt-private-cloud`, `transit-hub-frankfurt`, `us-east-datacenter`, `internet-dmz`) and **8 enforcement points** across both tiers:

- **East-West Tier (`EAST_WEST`):** `aws-nsg-billing` (`AWS_SECURITY_GROUP`), `azure-nsg-payment` (`AZURE_NSG`), `nsxt-dfw-overlay` (`VMWARE_NSXT`).
- **North-South Tier (`NORTH_SOUTH`):** `aws-network-firewall-eu` (`AWS_NETWORK_FIREWALL`), `azure-firewall-eu` (`AZURE_FIREWALL`), `checkpoint-core-eu` (`CHECKPOINT`), `cisco-core-router` (`CISCO_IOS`), `paloalto-us-east` (`PALO_ALTO`).

When `migration_bridge.py` compiles a rule, `filter_bundle_for_enforcement_point()` guarantees that each of the 8 vendor exporters (`NSXTExporter`, `AWSExporter`, `AzureExporter`, `CheckPointExporter`, `CiscoExporter`, `PaloAltoExporter`) emits ONLY the rules whose packet path traverses that specific enforcement point, and persists an auditable `enforcement_routing_plan.json`.

## Pros and Cons of the Options

### Option 1: Two-Tier Topology Routing Solver (`TopologyRouter`)

- Good, because untraversed devices receive zero unnecessary rules, preserving cloud SG quotas, switch TCAM, and ESXi `vsip` kernel memory.
- Good, because Longest Prefix Match cleanly handles overlapping prefixes and `0.0.0.0/0` Internet DMZ resolution.
- Good, because the routing graph is declarative JSON that can be generated directly from Nautobot SSoT, versioned in Git, and cross-checked against Batfish live routing snapshots (see [ADR-006](ADR-006-batfish-digital-twin-and-gitops-reconciliation.md)).
- Bad, because single-shortest-path BFS assumes symmetric shortest-hop transit and does not model policy-based routing (PBR), ECMP multi-path divergence, or asymmetric return paths without additional graph extensions.

### Option 2: Global Rule Broadcast

- Good, because it requires zero topology knowledge.
- Bad, because it violates AWS/Azure Security Group rule limits, bloats hypervisor kernel tables, and breaks least-privilege security posture.

### Option 3: Manual Firewall Selection

- Good, because it handles ad-hoc routing exceptions via human judgment.
- Bad, because developers do not know transit firewall topologies, causing high error rates, half-provisioned paths, and multi-day ticket ping-pong.

### Option 4: Live BGP/FIB Querying Inside the Compiler

- Good, because it reflects instantaneous forwarding plane state.
- Bad, because it couples compilation availability to production WAN reachability, breaks deterministic offline Git builds, and risks compiling transient failover states as permanent firewall policy.

## Consequences

- **Positive:** Produces deterministic per-device rule subsets and an auditable `enforcement_routing_plan.json` on every compilation run.
- **Positive:** Decouples business policy authors (`policies.yaml`) from physical and cloud network topology (`routing_topology.json`).
- **Negative / Trade-off:** Stale topology graphs will misplace rules if Nautobot subnet-to-zone sync lags behind real routing changes; this risk is mitigated by Batfish pre-flight simulation ([ADR-006](ADR-006-batfish-digital-twin-and-gitops-reconciliation.md)).
- **Action Required Before Production:** Replace any RFC 1918 lab overlap in PoC fixtures with authoritative Nautobot VRF/prefix exports and extend BFS to support all-shortest-paths when active-active multi-hub ECMP transit is enabled.

## Re-Check / Invalidation Triggers

Re-open and re-evaluate this ADR if ANY of the following measurable conditions occur:

1. **Multi-Path / Asymmetric Transit Divergence:** Production transit adopts active-active ECMP or asymmetric regional failover where traffic traverses > 1 parallel firewall chain between the same `(src_zone, dst_zone)` pair (requires upgrading BFS single-path solver to all-valid-paths / Batfish-informed multipath graph traversal).
2. **Graph Staleness Incidents:** Topology graph drift causes more than 1 Batfish reachability failure per month due to unmodeled subnet or adjacency changes (requires automating real-time Nautobot -> `routing_topology.json` webhook generation).
3. **Compile Latency Ceiling:** Total path resolution and per-device bundle filtering exceeds 5 seconds in CI for an estate of 50,000+ active leases (requires prefix-trie indexing and zone-pair memoization).
4. **Overlapping RFC 1918 Multi-Tenancy:** Multiple isolated VRFs reuse identical IPv4 address space without VRF-scoped lookup keys (requires changing `resolve_zone_for_ip(ip)` to `resolve_zone_for_ip(vrf, ip)`).
