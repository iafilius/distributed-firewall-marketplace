"""
Platform-Agnostic Firewall Policy Data Models
"""
from dataclasses import dataclass, field
from typing import List, Dict, Optional

@dataclass
class NetworkObject:
    name: str
    cidrs: List[str]
    comment: str = ""

@dataclass
class ServiceObject:
    name: str
    protocol: str  # tcp, udp, icmp, any
    port: Optional[str] = None  # e.g., "443", "1024-2048", "any"
    comment: str = ""

@dataclass
class PolicyRule:
    name: str
    sources: List[str]
    destinations: List[str]
    services: List[str]
    action: str  # accept, drop, reject
    logging: bool = True
    comment: str = ""

@dataclass
class NatRule:
    name: str
    nat_type: str  # DNAT, SNAT, STATIC_1TO1
    original_source: str = "ANY"
    original_destination: str = "ANY"
    original_service: str = "ANY"
    translated_source: str = "ORIGINAL"
    translated_destination: str = "ORIGINAL"
    translated_service: str = "ORIGINAL"
    internal_ip: Optional[str] = None
    external_ip: Optional[str] = None
    comment: str = ""

@dataclass
class FirewallPolicyBundle:
    name: str
    networks: Dict[str, NetworkObject] = field(default_factory=dict)
    services: Dict[str, ServiceObject] = field(default_factory=dict)
    rules: List[PolicyRule] = field(default_factory=list)
    nat_rules: List[NatRule] = field(default_factory=list)
