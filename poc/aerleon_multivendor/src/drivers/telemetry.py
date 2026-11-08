#!/usr/bin/env python3
"""
==============================================================================
Closed-Loop Telemetry Engine & Day-2 Supportability Simulator
==============================================================================
Powers the Backstage "Test My Connection" self-service reachability debugger
and automates 30-day dormant rule pruning (Zombie Lease Pruning).
==============================================================================
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional
from datetime import datetime
from .base import ConnectionState, FlowTelemetryResult, ServiceSubscriptionLease
from .manager import EnforcementManager


@dataclass
class ConnectionDiagnosticReport:
    lease_id: str
    overall_health: str
    latency_ms: float
    total_packets: int
    enforcer_breakdowns: List[FlowTelemetryResult]
    diagnostic_summary: str
    recommendation: str


@dataclass
class DormantLeaseReport:
    active_leases_evaluated: int
    dormant_leases_detected: int
    dormant_lease_ids: List[str]
    potential_acl_terms_pruned: int
    audit_summary: str


class TelemetryEngine:
    """
    Simulates Day-2 observability, reachability diagnostics, and dormant rule
    auditing by polling active enforcement drivers.
    """

    def __init__(self, manager: EnforcementManager):
        self._manager = manager

    def diagnose_connection(self, lease_id: str) -> ConnectionDiagnosticReport:
        """
        Executes a real-time 'Test My Connection' diagnostic query across all
        participating enforcers on the packet path.
        """
        telemetry_results = self._manager.query_telemetry(lease_id)

        if not telemetry_results:
            return ConnectionDiagnosticReport(
                lease_id=lease_id,
                overall_health="UNKNOWN",
                latency_ms=0.0,
                total_packets=0,
                enforcer_breakdowns=[],
                diagnostic_summary=f"No active enforcement found for lease {lease_id}",
                recommendation="Verify that the lease has been approved in Backstage."
            )

        total_packets = sum(r.packets_transferred for r in telemetry_results)
        avg_latency = (
            sum(r.latency_ms for r in telemetry_results) / len(telemetry_results)
            if telemetry_results else 0.0
        )

        has_drops = any(r.state == ConnectionState.DROPPED for r in telemetry_results)
        is_dormant = all(r.state == ConnectionState.DORMANT for r in telemetry_results)

        if has_drops:
            overall_health = "CRITICAL_DROP"
            summary = "Packet drops detected at one or more enforcement points on the packet path."
            recommendation = "Review security guardrails and host packet filter logs."
        elif is_dormant or total_packets == 0:
            overall_health = "DORMANT_ZERO_TRAFFIC"
            summary = "Policy is active on enforcers, but zero socket traffic has been recorded."
            recommendation = "Verify destination application listener port is active."
        else:
            overall_health = "HEALTHY_ESTABLISHED"
            summary = (
                f"End-to-end socket flow verified across {len(telemetry_results)} "
                f"enforcer(s). Total packets: {total_packets:,}."
            )
            recommendation = "No action needed. Connection is operating normally."

        return ConnectionDiagnosticReport(
            lease_id=lease_id,
            overall_health=overall_health,
            latency_ms=round(avg_latency, 2),
            total_packets=total_packets,
            enforcer_breakdowns=telemetry_results,
            diagnostic_summary=summary,
            recommendation=recommendation
        )

    def audit_dormant_leases(
        self,
        leases: List[ServiceSubscriptionLease],
        inactivity_days: int = 30
    ) -> DormantLeaseReport:
        """
        Audits all active leases and identifies zombie rules that have recorded
        zero traffic over the specified inactivity window (SVC-04).
        """
        dormant_ids: List[str] = []

        for lease in leases:
            reports = self._manager.query_telemetry(lease.lease_id, time_window_hours=inactivity_days * 24)
            total_traffic = sum(r.packets_transferred for r in reports)
            if total_traffic == 0:
                dormant_ids.append(lease.lease_id)

        return DormantLeaseReport(
            active_leases_evaluated=len(leases),
            dormant_leases_detected=len(dormant_ids),
            dormant_lease_ids=dormant_ids,
            potential_acl_terms_pruned=len(dormant_ids) * 2,
            audit_summary=(
                f"Evaluated {len(leases)} leases over a {inactivity_days}-day window: "
                f"Identified {len(dormant_ids)} dormant zombie lease(s) eligible for automated pruning."
            )
        )
