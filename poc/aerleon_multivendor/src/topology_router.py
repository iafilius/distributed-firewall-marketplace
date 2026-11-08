"""
Topology Graph & Two-Tier Path Resolution Engine
Calculates the sequence of firewall enforcement points traversed by a flow (East-West + North-South)
and filters policy rules per target enforcement device.
"""
import json
import ipaddress
from typing import Dict, Any, List, Set, Optional
from collections import deque
from models import FirewallPolicyBundle, PolicyRule, NetworkObject, ServiceObject

class TopologyRouter:
    def __init__(self, topology_filepath: str):
        with open(topology_filepath, 'r') as f:
            self.data: Dict[str, Any] = json.load(f)
        
        self.zones = self.data.get("zones", {})
        self.enforcement_points = self.data.get("enforcement_points", {})
        self.adjacencies = self.data.get("adjacencies", [])
        self._build_graph()

    def _build_graph(self):
        """Builds an adjacency list of (neighbor_zone, enforcement_point) for North-South transit."""
        self.graph: Dict[str, List[Dict[str, str]]] = {z: [] for z in self.zones}
        for adj in self.adjacencies:
            src = adj["from"]
            dst = adj["to"]
            ep = adj["enforcement_point"]
            if src in self.graph:
                self.graph[src].append({"neighbor": dst, "enforcement_point": ep})
            if adj.get("bidirectional", True) and dst in self.graph and src != dst:
                self.graph[dst].append({"neighbor": src, "enforcement_point": ep})

    def resolve_zone_for_ip(self, ip_str: str) -> Optional[str]:
        """Matches an IP or CIDR to the containing Security Zone using longest prefix match."""
        if ip_str.upper() == "ANY" or ip_str == "0.0.0.0/0":
            return "internet-dmz"

        try:
            target_net = ipaddress.ip_network(ip_str if "/" in ip_str else f"{ip_str}/32", strict=False)
        except ValueError:
            return None

        best_match_zone = None
        best_prefix_len = -1

        for zone_id, zone_info in self.zones.items():
            for subnet_str in zone_info.get("subnets", []):
                try:
                    z_net = ipaddress.ip_network(subnet_str, strict=False)
                    if target_net.subnet_of(z_net) or target_net == z_net:
                        if z_net.prefixlen > best_prefix_len:
                            best_prefix_len = z_net.prefixlen
                            best_match_zone = zone_id
                except ValueError:
                    continue

        return best_match_zone

    def find_enforcement_points_for_path(self, src_zone: str, dst_zone: str) -> List[str]:
        """
        Two-Tier Path Solver:
        1. Intra-Zone: Returns local East-West microsegmentation enforcer (e.g. NSX-T DFW, AWS SG, Azure NSG).
        2. Inter-Zone: Traverses Source East-West enforcer -> North-South Transit Path -> Dest East-West enforcer.
        """
        if not src_zone or not dst_zone:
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
        queue = deque([(src_zone, [])])
        visited: Set[str] = {src_zone}
        transit_path: List[str] = []

        while queue:
            current_zone, path_eps = queue.popleft()

            if current_zone == dst_zone:
                transit_path = path_eps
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

    def get_enforcement_points_for_rule(self, rule: PolicyRule, networks: Dict[str, NetworkObject]) -> List[str]:
        """Calculates all traversed enforcement points for a PolicyRule across all source/destination combinations."""
        all_eps: Set[str] = set()

        # Resolve all source CIDRs
        src_cidrs = []
        for src_name in rule.sources:
            if src_name in networks:
                src_cidrs.extend(networks[src_name].cidrs)
            else:
                src_cidrs.append(src_name)

        # Resolve all destination CIDRs
        dst_cidrs = []
        for dst_name in rule.destinations:
            if dst_name in networks:
                dst_cidrs.extend(networks[dst_name].cidrs)
            else:
                dst_cidrs.append(dst_name)

        # Compute paths for each (src_cidr, dst_cidr) pair
        for src in src_cidrs:
            src_zone = self.resolve_zone_for_ip(src)
            for dst in dst_cidrs:
                dst_zone = self.resolve_zone_for_ip(dst)
                if src_zone and dst_zone:
                    eps = self.find_enforcement_points_for_path(src_zone, dst_zone)
                    all_eps.update(eps)

        return sorted(list(all_eps))

    def filter_bundle_for_enforcement_point(self, bundle: FirewallPolicyBundle, target_ep: str) -> FirewallPolicyBundle:
        """Returns a targeted FirewallPolicyBundle containing ONLY rules traversing target_ep."""
        filtered_bundle = FirewallPolicyBundle(
            name=f"{bundle.name}_{target_ep}",
            networks=bundle.networks,
            services=bundle.services,
            rules=[]
        )

        for rule in bundle.rules:
            eps = self.get_enforcement_points_for_rule(rule, bundle.networks)
            if target_ep in eps:
                filtered_bundle.rules.append(rule)

        return filtered_bundle
