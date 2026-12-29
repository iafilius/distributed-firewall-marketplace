# Enterprise Network Security Governance Framework (OPA Rego)
# Package: enterprise.firewall.guardrails

package enterprise.firewall.guardrails

import rego.v1

default allow := false
default emergency_override := false
default is_sandbox_consumer := false
default is_sandbox_provider := false

# -------------------------------------------------------------------------
# Corporate Constants & Helper Classifications
# -------------------------------------------------------------------------
insecure_ports := {80, 23, 21, 69}
allowed_protocols := {"TCP", "UDP"}
emergency_allowed_protocols := {"IP", "TCP", "UDP"}
sensitive_zones := {"ZONE_AZURE_PCI", "ZONE_ONPREM_SAP_DC", "ZONE_LEGACY_MAINFRAME"}
prod_zones := {"ZONE_AWS_PROD", "ZONE_AZURE_PCI", "ZONE_ONPREM_SAP_DC", "ZONE_LEGACY_MAINFRAME", "ZONE_SECURITY_SOC"}
valid_zones := prod_zones | {"ZONE_DEV_SANDBOX"}
authorized_breakglass_roles := {"secops-breakglass", "soc-incident-commander"}

normalized_protocol := upper(input.protocol) if is_string(input.protocol)

is_int(v) if {
	is_number(v)
	floor(v) == v
}

has_non_empty_string(v) if {
	is_string(v)
	trim_space(v) != ""
}

has_valid_consumer_zone if {
	is_string(input.consumer_zone)
	input.consumer_zone in valid_zones
}

has_valid_provider_zone if {
	is_string(input.provider_zone)
	input.provider_zone in valid_zones
}

has_valid_zones if {
	has_valid_consumer_zone
	has_valid_provider_zone
}

has_consumer_app if has_non_empty_string(input.consumer_app)
has_provider_app if has_non_empty_string(input.provider_app)

is_insecure_port if {
	is_int(input.port)
	input.port in insecure_ports
}

is_sandbox_consumer if input.consumer_zone == "ZONE_DEV_SANDBOX"
is_sandbox_provider if input.provider_zone == "ZONE_DEV_SANDBOX"

is_sandbox_involved if is_sandbox_consumer
is_sandbox_involved if is_sandbox_provider

is_sensitive_target if input.provider_zone in sensitive_zones
is_prod_consumer if input.consumer_zone in prod_zones
is_prod_target if input.provider_zone in prod_zones

is_prod_involved if is_prod_consumer
is_prod_involved if is_prod_target

is_valid_protocol if normalized_protocol in allowed_protocols
is_valid_emergency_protocol if normalized_protocol in emergency_allowed_protocols

has_valid_standard_port if {
	is_int(input.port)
	input.port >= 1
	input.port <= 65535
}

has_valid_emergency_port if {
	normalized_protocol == "IP"
	is_int(input.port)
	input.port == 0
}

has_valid_emergency_port if {
	normalized_protocol in {"TCP", "UDP"}
	is_int(input.port)
	input.port >= 0
	input.port <= 65535
}

has_valid_ttl if {
	is_int(input.lease_duration_days)
	input.lease_duration_days >= 1
	input.lease_duration_days <= 365
}

has_ticket_ref if has_non_empty_string(input.ticket_ref)

has_incident_ticket if {
	is_string(input.ticket_ref)
	regex.match("^INCIDENT-[A-Za-z0-9-]+$", input.ticket_ref)
}

is_valid_cidr(cidr) if {
	is_string(cidr)
	net.cidr_is_valid(cidr)
}

cidr_prefix_len(cidr) := prefix if {
	is_valid_cidr(cidr)
	parts := split(cidr, "/")
	count(parts) == 2
	prefix := to_number(parts[1])
}

is_ipv6_cidr(cidr) if {
	is_valid_cidr(cidr)
	contains(cidr, ":")
}

is_overly_broad_cidr(cidr) if {
	not is_ipv6_cidr(cidr)
	cidr_prefix_len(cidr) < 8
}

is_overly_broad_cidr(cidr) if {
	is_ipv6_cidr(cidr)
	cidr_prefix_len(cidr) < 16
}

is_emergency_request if input.is_emergency_quarantine == true

# Trusted server-side auth_context MUST be injected exclusively by the
# authoritative policy middleware (never trusted from raw client JSON).
# Emergency quarantine is strictly DROP-only (never permits wildcard ALLOW).
is_authorized_emergency_quarantine if {
	input.is_emergency_quarantine == true
	input.action == "DROP"
	input.auth_context.verified == true
	input.auth_context.role in authorized_breakglass_roles
	has_non_empty_string(input.auth_context.actor)
	has_incident_ticket
}

# -------------------------------------------------------------------------
# 1. INPUT INTEGRITY & FAIL-CLOSED SCHEMA GUARDRAILS
# -------------------------------------------------------------------------

deny contains msg if {
	not has_valid_consumer_zone
	msg := sprintf("INVALID_ZONE: Unknown or missing consumer_zone '%v'.", [object.get(input, "consumer_zone", "<missing>")])
}

deny contains msg if {
	not has_valid_provider_zone
	msg := sprintf("INVALID_ZONE: Unknown or missing provider_zone '%v'.", [object.get(input, "provider_zone", "<missing>")])
}

deny contains msg if {
	not has_consumer_app
	msg := "MISSING_REQUIRED_FIELD: consumer_app must be a non-empty string."
}

deny contains msg if {
	not has_provider_app
	msg := "MISSING_REQUIRED_FIELD: provider_app must be a non-empty string."
}

deny contains msg if {
	"is_emergency_quarantine" in object.keys(input)
	not is_boolean(input.is_emergency_quarantine)
	msg := "INVALID_FIELD_TYPE: is_emergency_quarantine must be a boolean."
}

deny contains msg if {
	not is_emergency_request
	"action" in object.keys(input)
	input.action != "ALLOW"
	msg := sprintf("INVALID_ACTION: Non-emergency self-service requests only support action 'ALLOW' (got '%v').", [input.action])
}

deny contains msg if {
	not is_emergency_request
	not is_valid_protocol
	msg := sprintf("INVALID_PROTOCOL: Standard self-service leases only allow TCP or UDP (got '%v').", [object.get(input, "protocol", "<missing>")])
}

deny contains msg if {
	is_emergency_request
	not is_valid_emergency_protocol
	msg := sprintf("INVALID_PROTOCOL: Emergency quarantine requests only allow IP, TCP, or UDP (got '%v').", [object.get(input, "protocol", "<missing>")])
}

deny contains msg if {
	not is_emergency_request
	not has_valid_standard_port
	msg := sprintf("INVALID_PORT: Standard TCP/UDP leases require an integer port in range 1..65535 (got '%v').", [object.get(input, "port", "<missing>")])
}

deny contains msg if {
	is_emergency_request
	not has_valid_emergency_port
	msg := sprintf("INVALID_PORT: Invalid port '%v' for emergency quarantine protocol '%v'.", [object.get(input, "port", "<missing>"), object.get(input, "protocol", "<missing>")])
}

deny contains msg if {
	not has_valid_ttl
	msg := sprintf("INVALID_TTL: lease_duration_days must be an integer between 1 and 365 (got '%v').", [object.get(input, "lease_duration_days", "<missing>")])
}

deny contains msg if {
	not is_valid_cidr(object.get(input, "source_subnet", null))
	msg := sprintf("INVALID_CIDR: source_subnet '%v' is missing or not a valid CIDR.", [object.get(input, "source_subnet", "<missing>")])
}

deny contains msg if {
	not is_valid_cidr(object.get(input, "destination_cidr", null))
	msg := sprintf("INVALID_CIDR: destination_cidr '%v' is missing or not a valid CIDR.", [object.get(input, "destination_cidr", "<missing>")])
}

# -------------------------------------------------------------------------
# 2. HARD SECURITY VIOLATIONS (Enterprise Guardrails 1-6)
# -------------------------------------------------------------------------

# Guardrail 1: Environment Isolation (Bidirectional Sandbox <-> Production/PCI Isolation)
deny contains msg if {
	has_valid_zones
	is_sandbox_consumer != is_sandbox_provider
	not is_authorized_emergency_quarantine
	msg := sprintf(
		"ENVIRONMENT_ISOLATION_VIOLATION: Sandbox workload boundary crossing is strictly forbidden between '%v' (%v) and '%v' (%v).",
		[
			object.get(input, "consumer_app", "<missing>"),
			object.get(input, "consumer_zone", "<missing>"),
			object.get(input, "provider_app", "<missing>"),
			object.get(input, "provider_zone", "<missing>"),
		],
	)
}

# Guardrail 2: Ban Cleartext / Insecure Protocols Across All Production Zones
deny contains msg if {
	is_insecure_port
	is_prod_involved
	not is_authorized_emergency_quarantine
	msg := sprintf(
		"CLEARTEXT_PROTOCOL_FORBIDDEN: Port %v (unencrypted cleartext) is prohibited across production zones ('%v' -> '%v'). Use TLS 1.3 / SSH / mTLS.",
		[
			input.port,
			object.get(input, "consumer_zone", "<missing>"),
			object.get(input, "provider_zone", "<missing>"),
		],
	)
}

# Guardrail 3: Blast Radius Limit (Overly Broad Source or Destination CIDRs)
deny contains msg if {
	is_overly_broad_cidr(input.destination_cidr)
	not is_authorized_emergency_quarantine
	msg := sprintf(
		"BLAST_RADIUS_VIOLATION: Overly broad destination_cidr '%v' (IPv4 prefix < /8 or IPv6 prefix < /16) is strictly prohibited in self-service requests.",
		[input.destination_cidr],
	)
}

deny contains msg if {
	is_overly_broad_cidr(input.source_subnet)
	msg := sprintf(
		"BLAST_RADIUS_VIOLATION: Overly broad source_subnet '%v' (IPv4 prefix < /8 or IPv6 prefix < /16) is strictly prohibited.",
		[input.source_subnet],
	)
}

# Guardrail 4: Ephemeral TTL Lease Duration Limit for Sandbox
deny contains msg if {
	is_sandbox_involved
	has_valid_ttl
	input.lease_duration_days > 7
	msg := sprintf("TTL_LIMIT_EXCEEDED: Sandbox leases cannot exceed 7 days (requested: %v days).", [input.lease_duration_days])
}

# Guardrail 5: Production leases must have a valid Ticket Reference
deny contains msg if {
	is_prod_involved
	not is_authorized_emergency_quarantine
	not has_ticket_ref
	msg := "COMPLIANCE_ERROR: Missing mandatory change ticket reference for Production access request."
}

# Guardrail 6: Emergency Break-Glass RBAC & Drop-Only Quarantine Enforcement
deny contains msg if {
	is_emergency_request
	not is_authorized_emergency_quarantine
	msg := "BREAKGLASS_RBAC_VIOLATION: Emergency quarantine requires action=='DROP', a verified auth_context (role in {'secops-breakglass', 'soc-incident-commander'}, non-empty actor), and a valid INCIDENT-<id> ticket reference."
}

# -------------------------------------------------------------------------
# 3. APPROVAL EVALUATION (Trust Matrix)
# -------------------------------------------------------------------------

# Intra-Zone standard connections (Distance 0) are auto-approved if compliant
allow if {
	not is_emergency_request
	count(deny) == 0
	has_valid_zones
	is_valid_protocol
	has_valid_standard_port
	not is_insecure_port
	input.consumer_zone == input.provider_zone
}

# Inter-Zone Production standard connections are approved if compliant
allow if {
	not is_emergency_request
	count(deny) == 0
	is_prod_consumer
	is_prod_target
	is_valid_protocol
	has_valid_standard_port
	not is_insecure_port
}

# Emergency Break-Glass override flag (strictly gated on RBAC + DROP-only + zero deny rules)
emergency_override if {
	is_authorized_emergency_quarantine
	count(deny) == 0
}
