"""
Topology Graph & Two-Tier Path Resolution Engine
Calculates the sequence of firewall enforcement points traversed by a flow (East-West + North-South)
and filters policy rules per target enforcement device.
"""
import ipaddress
import json
from collections import deque
from typing import Any, Dict, List, Optional, Set, Union

from models import FirewallPolicyBundle, NetworkObject, PolicyRule

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class TopologyRouter:
    def __init__(self, topology_filepath: str):
        with open(topology_filepath, "r", encoding="utf-8") as f:
            self.data: Dict[str, Any] = json.load(f)

        self.zones: Dict[str, Dict[str, Any]] = self.data.get("zones", {})
        self.enforcement_points: Dict[str, Dict[str, Any]] = self.data.get("enforcement_points", {})
        self.adjacencies: List[Dict[str, Any]] = self.data.get("adjacencies", [])
        self._build_graph()

    def _build_graph(self) -> None:
        """Validates topology referential integrity and builds adjacency list for North-South transit."""
        # Validate zone east_west_enforcement references
        for zone_id, zone_info in self.zones.items():
            ew_ep = zone_info.get("east_west_enforcement")
            if ew_ep is not None and ew_ep not in self.enforcement_points:
                raise ValueError(
                    f"Zone '{zone_id}' references unknown east_west_enforcement '{ew_ep}'"
                )

        self.graph: Dict[str, List[Dict[str, str]]] = {z: [] for z in self.zones}
        for idx, adj in enumerate(self.adjacencies):
            src = adj.get("from")
            dst = adj.get("to")
            ep = adj.get("enforcement_point")

            if src not in self.zones:
                raise ValueError(
                    f"Adjacency #{idx} references unknown source zone '{src}'"
                )
            if dst not in self.zones:
                raise ValueError(
                    f"Adjacency #{idx} references unknown destination zone '{dst}'"
                )
            if ep not in self.enforcement_points:
                raise ValueError(
                    f"Adjacency #{idx} references unknown enforcement_point '{ep}'"
                )

            self.graph[src].append({"neighbor": dst, "enforcement_point": ep})
            if adj.get("bidirectional", True) and src != dst:
                self.graph[dst].append({"neighbor": src, "enforcement_point": ep})

    @staticmethod
    def _parse_ip_network(ip_str: str) -> Optional[IPNetwork]:
        """Safely parses IPv4/IPv6 addresses (bare or CIDR) into an ip_network."""
        try:
            if "/" in ip_str:
                return ipaddress.ip_network(ip_str, strict=False)
            addr = ipaddress.ip_address(ip_str)
            return ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
        except ValueError:
            return None

    def resolve_zone_for_ip(self, ip_str: str) -> Optional[str]:
        """Matches an IP or CIDR to the containing Security Zone using longest prefix match."""
        if ip_str.upper() == "ANY" or ip_str in ("0.0.0.0/0", "::/0"):
            return "internet-dmz" if "internet-dmz" in self.zones else None

        target_net = self._parse_ip_network(ip_str)
        if target_net is None:
            return None

        best_match_zone: Optional[str] = None
        best_prefix_len = -1

        for zone_id, zone_info in self.zones.items():
            for subnet_str in zone_info.get("subnets", []):
                z_net = self._parse_ip_network(subnet_str)
                if z_net is None or target_net.version != z_net.version:
                    continue
                if target_net.subnet_of(z_net):
                    if z_net.prefixlen > best_prefix_len:
                        best_prefix_len = z_net.prefixlen
                        best_match_zone = zone_id

        return best_match_zone

    def resolve_zones_for_ip(self, ip_str: str) -> List[str]:
        """
        Resolves an IP or CIDR to all matching Security Zones.
        For a supernet covering multiple zone subnets (prefixlen < zone subnet prefixlen),
        returns every covered zone; otherwise falls back to longest-prefix-match resolve_zone_for_ip.
        """
        if ip_str.upper() == "ANY" or ip_str in ("0.0.0.0/0", "::/0"):
            return ["internet-dmz"] if "internet-dmz" in self.zones else []

        target_net = self._parse_ip_network(ip_str)
        if target_net is None:
            return []

        covered_zones: List[str] = []
        for zone_id, zone_info in self.zones.items():
            for subnet_str in zone_info.get("subnets", []):
                z_net = self._parse_ip_network(subnet_str)
                if z_net is None or target_net.version != z_net.version:
                    continue
                # Supernet match against specific zone subnets (ignore 0.0.0.0/0 / ::/0 default route)
                if z_net.prefixlen > 0 and target_net.prefixlen < z_net.prefixlen and target_net.overlaps(z_net):
                    if zone_id not in covered_zones:
                        covered_zones.append(zone_id)

        if covered_zones:
            return covered_zones

        single = self.resolve_zone_for_ip(ip_str)
        return [single] if single else []

    def find_enforcement_points_for_path(self, src_zone: str, dst_zone: str) -> List[str]:
        """
        Two-Tier Path Solver:
        1. Intra-Zone: Returns local East-West microsegmentation enforcer (e.g. NSX-T DFW, AWS SG, Azure NSG).
        2. Inter-Zone: Traverses Source East-West enforcer -> North-South Transit Path -> Dest East-West enforcer.
           Returns [] if no routed path exists between disconnected/air-gapped zones.
        """
        if not src_zone or not dst_zone:
            return []
        if src_zone not in self.zones or dst_zone not in self.zones:
            return []

        # Case 1: Intra-zone local East-West flow
        if src_zone == dst_zone:
            ew_ep = self.zones.get(src_zone, {}).get("east_west_enforcement")
            if ew_ep:
                return [ew_ep]
            # Check explicit self-adjacency fallback
            for adj in self.adjacencies:
                if adj["from"] == src_zone and adj["to"] == src_zone:
                    return [adj["enforcement_point"]]
            return []

        # Case 2: Inter-zone North-South routed flow
        queue: deque[tuple[str, List[str]]] = deque([(src_zone, [])])
        visited: Set[str] = {src_zone}
        transit_path: List[str] = []
        found = False

        while queue:
            current_zone, path_eps = queue.popleft()

            if current_zone == dst_zone:
                transit_path = path_eps
                found = True
                break

            for edge in self.graph.get(current_zone, []):
                neighbor = edge["neighbor"]
                ep = edge["enforcement_point"]

                if neighbor not in visited:
                    visited.add(neighbor)
                    new_path = list(path_eps)
                    if ep not in new_path:
                        new_path.append(ep)
                    queue.append((neighbor, new_path))

        # Disconnected / air-gapped zones MUST NOT hallucinate enforcement points
        if not found:
            return []

        # Compose full Two-Tier chain: Source EW -> North-South Transit Hops -> Dest EW
        full_chain: List[str] = []

        src_ew = self.zones.get(src_zone, {}).get("east_west_enforcement")
        if src_ew and src_ew not in full_chain:
            full_chain.append(src_ew)

        for ep in transit_path:
            if ep not in full_chain:
                full_chain.append(ep)

        dst_ew = self.zones.get(dst_zone, {}).get("east_west_enforcement")
        if dst_ew and dst_ew not in full_chain:
            full_chain.append(dst_ew)

        return full_chain

    @staticmethod
    def _is_global_any_rule(rule: PolicyRule) -> bool:
        """Returns True when BOTH sources and destinations contain explicit 'ANY'."""
        has_src_any = any(s.upper() == "ANY" for s in rule.sources)
        has_dst_any = any(d.upper() == "ANY" for d in rule.destinations)
        return has_src_any and has_dst_any

    def _resolve_object_zones(self, obj_name: str, networks: Dict[str, NetworkObject]) -> List[str]:
        cidrs = networks[obj_name].cidrs if obj_name in networks else [obj_name]
        zones: List[str] = []
        for cidr in cidrs:
            for z in self.resolve_zones_for_ip(cidr):
                if z not in zones:
                    zones.append(z)
        return zones

    def _eps_for_object_pair(
        self,
        src_name: str,
        dst_name: str,
        networks: Dict[str, NetworkObject],
    ) -> Set[str]:
        if src_name.upper() == "ANY" and dst_name.upper() == "ANY":
            return set(self.enforcement_points.keys())

        eps: Set[str] = set()
        src_zones = self._resolve_object_zones(src_name, networks)
        dst_zones = self._resolve_object_zones(dst_name, networks)
        for sz in src_zones:
            for dz in dst_zones:
                eps.update(self.find_enforcement_points_for_path(sz, dz))
        return eps

    def get_enforcement_points_for_rule(
        self, rule: PolicyRule, networks: Dict[str, NetworkObject]
    ) -> List[str]:
        """Calculates all traversed enforcement points for a PolicyRule across all source/destination combinations."""
        if self._is_global_any_rule(rule):
            return sorted(self.enforcement_points.keys())

        all_eps: Set[str] = set()
        for src_name in rule.sources:
            for dst_name in rule.destinations:
                all_eps.update(self._eps_for_object_pair(src_name, dst_name, networks))

        return sorted(all_eps)

    def filter_bundle_for_enforcement_point(
        self, bundle: FirewallPolicyBundle, target_ep: str
    ) -> FirewallPolicyBundle:
        """
        Returns a targeted FirewallPolicyBundle containing ONLY rules traversing target_ep,
        with each rule's sources/destinations scoped to the objects participating in paths
        through target_ep and networks/services pruned to referenced objects only.
        """
        filtered_rules: List[PolicyRule] = []
        referenced_nets: Set[str] = set()
        referenced_svcs: Set[str] = set()

        for rule in bundle.rules:
            if self._is_global_any_rule(rule):
                if target_ep in self.enforcement_points:
                    scoped_rule = PolicyRule(
                        name=rule.name,
                        sources=["ANY"],
                        destinations=["ANY"],
                        services=list(rule.services),
                        action=rule.action,
                        logging=rule.logging,
                        comment=rule.comment,
                    )
                    filtered_rules.append(scoped_rule)
                    for svc in scoped_rule.services:
                        if svc in bundle.services:
                            referenced_svcs.add(svc)
                continue

            scoped_sources: List[str] = []
            scoped_destinations: List[str] = []

            for src_name in rule.sources:
                for dst_name in rule.destinations:
                    pair_eps = self._eps_for_object_pair(src_name, dst_name, bundle.networks)
                    if target_ep in pair_eps:
                        if src_name not in scoped_sources:
                            scoped_sources.append(src_name)
                        if dst_name not in scoped_destinations:
                            scoped_destinations.append(dst_name)

            if scoped_sources and scoped_destinations:
                scoped_rule = PolicyRule(
                    name=rule.name,
                    sources=scoped_sources,
                    destinations=scoped_destinations,
                    services=list(rule.services),
                    action=rule.action,
                    logging=rule.logging,
                    comment=rule.comment,
                )
                filtered_rules.append(scoped_rule)
                for s in scoped_sources:
                    if s in bundle.networks:
                        referenced_nets.add(s)
                for d in scoped_destinations:
                    if d in bundle.networks:
                        referenced_nets.add(d)
                for svc in scoped_rule.services:
                    if svc in bundle.services:
                        referenced_svcs.add(svc)

        pruned_networks = {
            name: obj for name, obj in bundle.networks.items() if name in referenced_nets
        }
        pruned_services = {
            name: obj for name, obj in bundle.services.items() if name in referenced_svcs
        }

        return FirewallPolicyBundle(
            name=f"{bundle.name}_{target_ep}",
            networks=pruned_networks,
            services=pruned_services,
            rules=filtered_rules,
        )
