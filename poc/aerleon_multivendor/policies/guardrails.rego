# Enterprise Network Security Governance Framework (OPA Rego)
# Package: enterprise.firewall.guardrails

package enterprise.firewall.guardrails

import rego.v1

default allow := false
default emergency_override := false

# -------------------------------------------------------------------------
# Corporate Constants & Helper Classifications
# -------------------------------------------------------------------------
insecure_ports := {80, 23, 21, 69}
allowed_protocols := {"TCP", "UDP"}
sensitive_zones := {"ZONE_AZURE_PCI", "ZONE_ONPREM_SAP_DC", "ZONE_LEGACY_MAINFRAME"}
prod_zones := {"ZONE_AWS_PROD", "ZONE_AZURE_PCI", "ZONE_ONPREM_SAP_DC", "ZONE_LEGACY_MAINFRAME", "ZONE_SECURITY_SOC"}
authorized_breakglass_roles := {"secops-breakglass", "soc-incident-commander"}

is_insecure_port if input.port in insecure_ports
is_sandbox_consumer if input.consumer_zone == "ZONE_DEV_SANDBOX"
is_sensitive_target if input.provider_zone in sensitive_zones
is_prod_consumer if input.consumer_zone in prod_zones
is_prod_target if input.provider_zone in prod_zones
is_valid_protocol if input.protocol in allowed_protocols
has_ticket_ref if {
	is_string(input.ticket_ref)
	input.ticket_ref != ""
}

has_incident_ticket if {
	is_string(input.ticket_ref)
	startswith(input.ticket_ref, "INCIDENT-")
}

# Trusted server-side auth_context MUST be injected exclusively by the
# authoritative policy middleware (never trusted from raw client JSON).
is_authorized_emergency_quarantine if {
	input.is_emergency_quarantine == true
	input.auth_context.verified == true
	input.auth_context.role in authorized_breakglass_roles
	is_string(input.auth_context.actor)
	input.auth_context.actor != ""
	has_incident_ticket
}

# -------------------------------------------------------------------------
# 1. HARD SECURITY VIOLATIONS (Deny Rules)
# -------------------------------------------------------------------------

# Guardrail 1: Environment Isolation (Sandbox cannot talk to Production/PCI)
deny contains msg if {
	is_sandbox_consumer
	input.provider_zone != "ZONE_DEV_SANDBOX"
	msg := sprintf("ENVIRONMENT_ISOLATION_VIOLATION: Sandbox workload '%v' is strictly forbidden from accessing Production/PCI '%v' in %v", [input.consumer_app, input.provider_app, input.provider_zone])
}

# Guardrail 2: Ban Cleartext / Insecure Protocols in Core & PCI Zones
deny contains msg if {
	is_insecure_port
	is_sensitive_target
	msg := sprintf("CLEARTEXT_PROTOCOL_FORBIDDEN: Port %v (unencrypted cleartext) is prohibited for target zone '%v'. Use TLS 1.3 / SSH / mTLS.", [input.port, input.provider_zone])
}

# Guardrail 3: Blast Radius Limit (Overly broad wildcard subnets)
deny contains msg if {
	input.destination_cidr == "0.0.0.0/0"
	not is_authorized_emergency_quarantine
	msg := "BLAST_RADIUS_VIOLATION: Full wildcard destination (0.0.0.0/0) is strictly prohibited in self-service requests."
}

# Guardrail 4: Ephemeral TTL Lease Duration Limit for Sandbox
deny contains msg if {
	is_sandbox_consumer
	input.lease_duration_days > 7
	msg := sprintf("TTL_LIMIT_EXCEEDED: Sandbox leases cannot exceed 7 days (requested: %v days).", [input.lease_duration_days])
}

# Guardrail 5: Production leases must have a valid Ticket Reference
deny contains msg if {
	not is_sandbox_consumer
	not is_authorized_emergency_quarantine
	not has_ticket_ref
	msg := "COMPLIANCE_ERROR: Missing mandatory change ticket reference for Production access request."
}

# Guardrail 6: Emergency Break-Glass RBAC Enforcement (Prevents Privilege Escalation)
deny contains msg if {
	input.is_emergency_quarantine == true
	not is_authorized_emergency_quarantine
	msg := "BREAKGLASS_RBAC_VIOLATION: Emergency quarantine requires a verified auth_context (role in {'secops-breakglass', 'soc-incident-commander'}, non-empty actor) and an INCIDENT-* ticket reference."
}

# -------------------------------------------------------------------------
# 2. APPROVAL EVALUATION (Trust Matrix)
# -------------------------------------------------------------------------

# Intra-Zone connections (Distance 0) are auto-approved if no hard deny
allow if {
	count(deny) == 0
	input.consumer_zone == input.provider_zone
}

# Inter-Zone Production connections are approved if compliant
allow if {
	count(deny) == 0
	is_prod_consumer
	is_prod_target
	is_valid_protocol
	not is_insecure_port
}

# Emergency Break-Glass override flag (strictly gated on RBAC + zero deny rules)
emergency_override if {
	is_authorized_emergency_quarantine
	count(deny) == 0
}
