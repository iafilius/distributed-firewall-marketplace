# Executable OPA Rego Test Suite for Enterprise Firewall Guardrails
# Run with: opa test poc/aerleon_multivendor/policies policies -v

package enterprise.firewall.guardrails_test

import data.enterprise.firewall.guardrails
import rego.v1

# -------------------------------------------------------------------------
# Helper: check whether any deny message contains a given violation prefix
# -------------------------------------------------------------------------
has_violation(denies, code) if {
	some msg in denies
	contains(msg, code)
}

# -------------------------------------------------------------------------
# Guardrail 1: Bidirectional Environment Isolation (Sandbox <-> Prod / PCI)
# -------------------------------------------------------------------------
test_guardrail1_sandbox_to_pci_denied if {
	req := {
		"request_id": "TEST-G1-PCI",
		"consumer_app": "DEV_SANDBOX_EXPERIMENT",
		"consumer_zone": "ZONE_DEV_SANDBOX",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "TCP",
		"port": 5432,
		"lease_duration_days": 5,
		"ticket_ref": "DEV-104",
		"source_subnet": "10.99.1.0/24",
		"destination_cidr": "10.200.1.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "ENVIRONMENT_ISOLATION_VIOLATION")
}

test_guardrail1_sandbox_to_aws_prod_denied if {
	req := {
		"request_id": "TEST-G1-PROD",
		"consumer_app": "DEV_SANDBOX_APP",
		"consumer_zone": "ZONE_DEV_SANDBOX",
		"provider_app": "AP_BILLING_PROD",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "TCP",
		"port": 443,
		"lease_duration_days": 3,
		"ticket_ref": "DEV-105",
		"source_subnet": "10.99.1.0/24",
		"destination_cidr": "10.100.1.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "ENVIRONMENT_ISOLATION_VIOLATION")
}

test_guardrail1_reverse_prod_to_sandbox_denied if {
	req := {
		"request_id": "TEST-G1-REVERSE",
		"consumer_app": "AP_BILLING_PROD",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "DEV_SANDBOX_APP",
		"provider_zone": "ZONE_DEV_SANDBOX",
		"protocol": "TCP",
		"port": 443,
		"lease_duration_days": 3,
		"ticket_ref": "SEC-105",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "10.99.1.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "ENVIRONMENT_ISOLATION_VIOLATION")
}

test_guardrail1_missing_consumer_app_still_fires_isolation_and_missing_field if {
	req := {
		"request_id": "TEST-G1-MISSING-APP",
		"consumer_zone": "ZONE_DEV_SANDBOX",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "TCP",
		"port": 443,
		"lease_duration_days": 3,
		"ticket_ref": "DEV-106",
		"source_subnet": "10.99.1.0/24",
		"destination_cidr": "10.200.1.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "MISSING_REQUIRED_FIELD")
	has_violation(denies, "ENVIRONMENT_ISOLATION_VIOLATION")
}

test_guardrail1_authorized_soc_quarantine_of_sandbox_host_permitted if {
	req := {
		"request_id": "TEST-G1-SANDBOX-QUARANTINE",
		"consumer_app": "COMPROMISED_SANDBOX_HOST",
		"consumer_zone": "ZONE_DEV_SANDBOX",
		"provider_app": "ALL_TARGET_ZONES",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "IP",
		"port": 0,
		"action": "DROP",
		"lease_duration_days": 1,
		"is_emergency_quarantine": true,
		"auth_context": {
			"verified": true,
			"role": "soc-incident-commander",
			"actor": "soc-ic@enterprise.example",
		},
		"ticket_ref": "INCIDENT-2045",
		"source_subnet": "10.99.1.55/32",
		"destination_cidr": "0.0.0.0/0",
	}
	not guardrails.allow with input as req
	guardrails.emergency_override with input as req
	count(guardrails.deny) == 0 with input as req
}

# -------------------------------------------------------------------------
# Guardrail 2: Cleartext Ports (80, 23, 21, 69) Across ALL Production Zones
# -------------------------------------------------------------------------
test_guardrail2_cleartext_port_80_sap_dc_denied if {
	req := {
		"request_id": "TEST-G2-80",
		"consumer_app": "AP_CHECKOUT_WEB",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_SAP_CORE_BACKEND",
		"provider_zone": "ZONE_ONPREM_SAP_DC",
		"protocol": "TCP",
		"port": 80,
		"lease_duration_days": 30,
		"ticket_ref": "SEC-4412",
		"source_subnet": "10.100.2.0/24",
		"destination_cidr": "10.60.2.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "CLEARTEXT_PROTOCOL_FORBIDDEN")
}

test_guardrail2_cleartext_port_80_intra_zone_aws_prod_denied if {
	req := {
		"request_id": "TEST-G2-INTRA-PROD-80",
		"consumer_app": "AP_BILLING_WEB",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_BILLING_API",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "TCP",
		"port": 80,
		"lease_duration_days": 30,
		"ticket_ref": "SEC-4419",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "10.100.2.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "CLEARTEXT_PROTOCOL_FORBIDDEN")
}

test_guardrail2_cleartext_port_23_pci_denied if {
	req := {
		"request_id": "TEST-G2-23",
		"consumer_app": "AP_OPS_JUMP",
		"consumer_zone": "ZONE_SECURITY_SOC",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "TCP",
		"port": 23,
		"lease_duration_days": 14,
		"ticket_ref": "SEC-4413",
		"source_subnet": "172.16.10.0/24",
		"destination_cidr": "10.200.1.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "CLEARTEXT_PROTOCOL_FORBIDDEN")
}

test_guardrail2_cleartext_port_21_mainframe_denied if {
	req := {
		"request_id": "TEST-G2-21",
		"consumer_app": "AP_SAP_CORE",
		"consumer_zone": "ZONE_ONPREM_SAP_DC",
		"provider_app": "US_LEGACY_MAINFRAME",
		"provider_zone": "ZONE_LEGACY_MAINFRAME",
		"protocol": "TCP",
		"port": 21,
		"lease_duration_days": 14,
		"ticket_ref": "SEC-4414",
		"source_subnet": "10.60.1.0/24",
		"destination_cidr": "10.30.1.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "CLEARTEXT_PROTOCOL_FORBIDDEN")
}

test_guardrail2_cleartext_port_69_tftp_pci_denied if {
	req := {
		"request_id": "TEST-G2-69",
		"consumer_app": "AP_NET_BACKUP",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "UDP",
		"port": 69,
		"lease_duration_days": 7,
		"ticket_ref": "SEC-4415",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "10.200.1.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "CLEARTEXT_PROTOCOL_FORBIDDEN")
}

test_guardrail2_string_port_80_denied_as_invalid_port if {
	req := {
		"request_id": "TEST-G2-STR-80",
		"consumer_app": "AP_BILLING_WEB",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "TCP",
		"port": "80",
		"lease_duration_days": 30,
		"ticket_ref": "SEC-4420",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "10.200.1.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "INVALID_PORT")
}

# -------------------------------------------------------------------------
# Guardrail 3: Blast Radius Limit (Source & Destination CIDRs)
# -------------------------------------------------------------------------
test_guardrail3_wildcard_destination_denied_without_emergency if {
	req := {
		"request_id": "TEST-G3-DENY",
		"consumer_app": "AP_BILLING_PROD",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "TCP",
		"port": 443,
		"lease_duration_days": 30,
		"ticket_ref": "SEC-9001",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "0.0.0.0/0",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "BLAST_RADIUS_VIOLATION")
}

test_guardrail3_wildcard_explicit_false_emergency_denied if {
	req := {
		"request_id": "TEST-G3-FALSE",
		"consumer_app": "AP_BILLING_PROD",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_BILLING_DB",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "TCP",
		"port": 443,
		"lease_duration_days": 30,
		"is_emergency_quarantine": false,
		"ticket_ref": "SEC-9002",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "0.0.0.0/0",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "BLAST_RADIUS_VIOLATION")
}

test_guardrail3_slash_1_destination_bypass_denied if {
	req := {
		"request_id": "TEST-G3-SLASH1",
		"consumer_app": "AP_BILLING_PROD",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "TCP",
		"port": 443,
		"lease_duration_days": 30,
		"ticket_ref": "SEC-9003",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "0.0.0.0/1",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "BLAST_RADIUS_VIOLATION")
}

test_guardrail3_ipv6_wildcard_destination_denied if {
	req := {
		"request_id": "TEST-G3-IPV6",
		"consumer_app": "AP_BILLING_PROD",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "TCP",
		"port": 443,
		"lease_duration_days": 30,
		"ticket_ref": "SEC-9004",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "::/0",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "BLAST_RADIUS_VIOLATION")
}

test_guardrail3_wildcard_source_subnet_denied if {
	req := {
		"request_id": "TEST-G3-SRC-WILDCARD",
		"consumer_app": "AP_BILLING_PROD",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "TCP",
		"port": 443,
		"lease_duration_days": 30,
		"ticket_ref": "SEC-9005",
		"source_subnet": "0.0.0.0/0",
		"destination_cidr": "10.200.1.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "BLAST_RADIUS_VIOLATION")
}

test_guardrail3_malformed_cidr_denied if {
	req := {
		"request_id": "TEST-G3-BAD-CIDR",
		"consumer_app": "AP_BILLING_PROD",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "TCP",
		"port": 443,
		"lease_duration_days": 30,
		"ticket_ref": "SEC-9006",
		"source_subnet": "not-a-cidr",
		"destination_cidr": "999.999.1.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "INVALID_CIDR")
}

# -------------------------------------------------------------------------
# Guardrail 4: Sandbox TTL <= 7 days & Global TTL 1..365 Integer Validation
# -------------------------------------------------------------------------
test_guardrail4_sandbox_ttl_exceeding_7_days_denied if {
	req := {
		"request_id": "TEST-G4-DENY",
		"consumer_app": "DEV_BILLING_STAGING",
		"consumer_zone": "ZONE_DEV_SANDBOX",
		"provider_app": "DEV_PAYMENT_MOCK",
		"provider_zone": "ZONE_DEV_SANDBOX",
		"protocol": "TCP",
		"port": 8443,
		"lease_duration_days": 8,
		"ticket_ref": "DEV-553",
		"source_subnet": "10.99.1.0/24",
		"destination_cidr": "10.99.2.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "TTL_LIMIT_EXCEEDED")
}

test_guardrail4_sandbox_ttl_exactly_7_days_intra_sandbox_allowed if {
	req := {
		"request_id": "TEST-G4-ALLOW-7",
		"consumer_app": "DEV_BILLING_STAGING",
		"consumer_zone": "ZONE_DEV_SANDBOX",
		"provider_app": "DEV_PAYMENT_MOCK",
		"provider_zone": "ZONE_DEV_SANDBOX",
		"protocol": "TCP",
		"port": 8443,
		"lease_duration_days": 7,
		"ticket_ref": "",
		"source_subnet": "10.99.1.0/24",
		"destination_cidr": "10.99.2.0/24",
	}
	guardrails.allow with input as req
	count(guardrails.deny) == 0 with input as req
}

test_invalid_ttl_zero_negative_null_omitted_denied if {
	base := {
		"request_id": "TEST-TTL",
		"consumer_app": "DEV_BILLING_STAGING",
		"consumer_zone": "ZONE_DEV_SANDBOX",
		"provider_app": "DEV_PAYMENT_MOCK",
		"provider_zone": "ZONE_DEV_SANDBOX",
		"protocol": "TCP",
		"port": 8443,
		"ticket_ref": "",
		"source_subnet": "10.99.1.0/24",
		"destination_cidr": "10.99.2.0/24",
	}

	# Omitted TTL
	not guardrails.allow with input as base
	has_violation(guardrails.deny, "INVALID_TTL") with input as base

	# Zero TTL
	zero_req := object.union(base, {"lease_duration_days": 0})
	not guardrails.allow with input as zero_req
	has_violation(guardrails.deny, "INVALID_TTL") with input as zero_req

	# Negative TTL
	neg_req := object.union(base, {"lease_duration_days": -5})
	not guardrails.allow with input as neg_req
	has_violation(guardrails.deny, "INVALID_TTL") with input as neg_req

	# Null TTL
	null_req := object.union(base, {"lease_duration_days": null})
	not guardrails.allow with input as null_req
	has_violation(guardrails.deny, "INVALID_TTL") with input as null_req

	# Over 365 days TTL
	over_req := object.union(base, {"lease_duration_days": 400})
	not guardrails.allow with input as over_req
	has_violation(guardrails.deny, "INVALID_TTL") with input as over_req
}

# -------------------------------------------------------------------------
# Input Integrity Bypass Defenses (Unknown Zones, PCI IP/0, Lowercase TCP)
# -------------------------------------------------------------------------
test_unknown_zone_same_source_dest_bypass_denied if {
	req := {
		"request_id": "TEST-C1-UNKNOWN-ZONE",
		"consumer_app": "ROGUE_APP",
		"consumer_zone": "ZONE_UNREGISTERED_BYPASS",
		"provider_app": "ROGUE_TARGET",
		"provider_zone": "ZONE_UNREGISTERED_BYPASS",
		"protocol": "TCP",
		"port": 443,
		"lease_duration_days": 30,
		"ticket_ref": "SEC-9999",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "10.100.2.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "INVALID_ZONE")
}

test_pci_standard_ip_port_0_bypass_denied if {
	req := {
		"request_id": "TEST-C2-PCI-IP0",
		"consumer_app": "AP_PAYMENT_WEB",
		"consumer_zone": "ZONE_AZURE_PCI",
		"provider_app": "AP_PAYMENT_DB",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "IP",
		"port": 0,
		"lease_duration_days": 30,
		"ticket_ref": "SEC-7777",
		"source_subnet": "10.200.1.0/24",
		"destination_cidr": "10.200.2.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "INVALID_PROTOCOL")
	has_violation(denies, "INVALID_PORT")
}

test_lowercase_protocol_tcp_normalized_and_allowed if {
	req := {
		"request_id": "TEST-LOWER-TCP",
		"consumer_app": "AP_BILLING_PROD",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "tcp",
		"port": 443,
		"lease_duration_days": 30,
		"ticket_ref": "SEC-8925",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "10.200.1.0/24",
	}
	guardrails.allow with input as req
	count(guardrails.deny) == 0 with input as req
}

# -------------------------------------------------------------------------
# Guardrail 5: Production missing/whitespace ticket_ref denied
# -------------------------------------------------------------------------
test_guardrail5_prod_empty_ticket_ref_denied if {
	req := {
		"request_id": "TEST-G5-EMPTY",
		"consumer_app": "AP_BILLING_PROD",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "TCP",
		"port": 443,
		"lease_duration_days": 30,
		"ticket_ref": "",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "10.200.1.0/24",
	}
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "COMPLIANCE_ERROR")
}

test_guardrail5_prod_whitespace_and_omitted_ticket_ref_denied if {
	omitted := {
		"request_id": "TEST-G5-OMITTED",
		"consumer_app": "AP_BILLING_PROD",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_BILLING_DB",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "TCP",
		"port": 3306,
		"lease_duration_days": 30,
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "10.100.2.0/24",
	}
	not guardrails.allow with input as omitted
	has_violation(guardrails.deny, "COMPLIANCE_ERROR") with input as omitted

	whitespace := object.union(omitted, {"ticket_ref": "   "})
	not guardrails.allow with input as whitespace
	has_violation(guardrails.deny, "COMPLIANCE_ERROR") with input as whitespace
}

# -------------------------------------------------------------------------
# Approval Matrix: Intra-Zone & Inter-Zone Compliant Connections
# -------------------------------------------------------------------------
test_intra_zone_prod_compliant_allowed if {
	req := {
		"request_id": "TEST-INTRA-PROD",
		"consumer_app": "AP_BILLING_WEB",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_BILLING_DB",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "TCP",
		"port": 3306,
		"lease_duration_days": 90,
		"ticket_ref": "CHG-1001",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "10.100.2.0/24",
	}
	guardrails.allow with input as req
	count(guardrails.deny) == 0 with input as req
	not guardrails.emergency_override with input as req
}

test_inter_zone_prod_compliant_allowed if {
	req := {
		"request_id": "TEST-INTER-PROD",
		"consumer_app": "AP_BILLING_PROD",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "TCP",
		"port": 443,
		"lease_duration_days": 90,
		"ticket_ref": "SEC-8921",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "10.200.1.0/24",
	}
	guardrails.allow with input as req
	count(guardrails.deny) == 0 with input as req
	not guardrails.emergency_override with input as req
}

test_inter_zone_prod_disallowed_protocol_denied if {
	req := {
		"request_id": "TEST-INTER-ICMP",
		"consumer_app": "AP_BILLING_PROD",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "AP_PAYMENT_PCI",
		"provider_zone": "ZONE_AZURE_PCI",
		"protocol": "ICMP",
		"port": 0,
		"lease_duration_days": 30,
		"ticket_ref": "SEC-8922",
		"source_subnet": "10.100.1.0/24",
		"destination_cidr": "10.200.1.0/24",
	}
	not guardrails.allow with input as req
	has_violation(guardrails.deny, "INVALID_PROTOCOL") with input as req
}

# -------------------------------------------------------------------------
# Guardrail 6: Emergency Break-Glass RBAC + Drop-Only Quarantine Enforcement
# -------------------------------------------------------------------------
test_emergency_override_permits_verified_secops_drop_only_quarantine if {
	req := {
		"request_id": "TEST-EMERG-01",
		"consumer_app": "INFECTED_HOST_ISOLATION",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "ALL_TARGET_ZONES",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "IP",
		"port": 0,
		"action": "DROP",
		"lease_duration_days": 1,
		"is_emergency_quarantine": true,
		"auth_context": {
			"verified": true,
			"role": "secops-breakglass",
			"actor": "soc-oncall@enterprise.example",
		},
		"ticket_ref": "INCIDENT-0099",
		"source_subnet": "10.100.1.99/32",
		"destination_cidr": "0.0.0.0/0",
	}
	not guardrails.allow with input as req
	guardrails.emergency_override with input as req
	count(guardrails.deny) == 0 with input as req
}

test_guardrail6_emergency_without_drop_action_denied if {
	allow_action_req := {
		"request_id": "TEST-EMERG-ALLOW",
		"consumer_app": "INFECTED_HOST_ISOLATION",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "ALL_TARGET_ZONES",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "IP",
		"port": 0,
		"action": "ALLOW",
		"lease_duration_days": 1,
		"is_emergency_quarantine": true,
		"auth_context": {
			"verified": true,
			"role": "secops-breakglass",
			"actor": "soc-oncall@enterprise.example",
		},
		"ticket_ref": "INCIDENT-0099",
		"source_subnet": "10.100.1.99/32",
		"destination_cidr": "0.0.0.0/0",
	}
	not guardrails.emergency_override with input as allow_action_req
	not guardrails.allow with input as allow_action_req
	has_violation(guardrails.deny, "BREAKGLASS_RBAC_VIOLATION") with input as allow_action_req

	omitted_action_req := object.remove(allow_action_req, ["action"])
	not guardrails.emergency_override with input as omitted_action_req
	not guardrails.allow with input as omitted_action_req
	has_violation(guardrails.deny, "BREAKGLASS_RBAC_VIOLATION") with input as omitted_action_req
}

test_guardrail6_unauthenticated_emergency_quarantine_denied if {
	unauthenticated_req := {
		"request_id": "TEST-EMERG-UNAUTH",
		"consumer_app": "UNPRIVILEGED_CALLER_APP",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "ALL_TARGET_ZONES",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "TCP",
		"port": 443,
		"action": "DROP",
		"lease_duration_days": 1,
		"is_emergency_quarantine": true,
		"ticket_ref": "",
		"source_subnet": "10.100.1.50/32",
		"destination_cidr": "0.0.0.0/0",
	}
	not guardrails.emergency_override with input as unauthenticated_req
	not guardrails.allow with input as unauthenticated_req
	has_violation(guardrails.deny, "BREAKGLASS_RBAC_VIOLATION") with input as unauthenticated_req
}

test_guardrail6_wrong_role_emergency_quarantine_denied if {
	wrong_role_req := {
		"request_id": "TEST-EMERG-WRONG-ROLE",
		"consumer_app": "APP_SQUAD_CALLER",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "ALL_TARGET_ZONES",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "IP",
		"port": 0,
		"action": "DROP",
		"lease_duration_days": 1,
		"is_emergency_quarantine": true,
		"auth_context": {
			"verified": true,
			"role": "developer",
			"actor": "dev@enterprise.example",
		},
		"ticket_ref": "INCIDENT-0100",
		"source_subnet": "10.100.1.50/32",
		"destination_cidr": "0.0.0.0/0",
	}
	not guardrails.emergency_override with input as wrong_role_req
	not guardrails.allow with input as wrong_role_req
	has_violation(guardrails.deny, "BREAKGLASS_RBAC_VIOLATION") with input as wrong_role_req
}

test_guardrail6_missing_incident_prefix_and_empty_suffix_denied if {
	bad_ticket_req := {
		"request_id": "TEST-EMERG-BAD-TICKET",
		"consumer_app": "INFECTED_HOST_ISOLATION",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "ALL_TARGET_ZONES",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "IP",
		"port": 0,
		"action": "DROP",
		"lease_duration_days": 1,
		"is_emergency_quarantine": true,
		"auth_context": {
			"verified": true,
			"role": "soc-incident-commander",
			"actor": "ic@enterprise.example",
		},
		"ticket_ref": "CHG-1234",
		"source_subnet": "10.100.1.50/32",
		"destination_cidr": "0.0.0.0/0",
	}
	not guardrails.emergency_override with input as bad_ticket_req
	not guardrails.allow with input as bad_ticket_req
	has_violation(guardrails.deny, "BREAKGLASS_RBAC_VIOLATION") with input as bad_ticket_req

	empty_suffix_req := object.union(bad_ticket_req, {"ticket_ref": "INCIDENT-"})
	not guardrails.emergency_override with input as empty_suffix_req
	not guardrails.allow with input as empty_suffix_req
	has_violation(guardrails.deny, "BREAKGLASS_RBAC_VIOLATION") with input as empty_suffix_req
}

test_guardrail6_whitespace_actor_denied if {
	req := {
		"request_id": "TEST-EMERG-WS-ACTOR",
		"consumer_app": "INFECTED_HOST_ISOLATION",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "ALL_TARGET_ZONES",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "IP",
		"port": 0,
		"action": "DROP",
		"lease_duration_days": 1,
		"is_emergency_quarantine": true,
		"auth_context": {
			"verified": true,
			"role": "secops-breakglass",
			"actor": "   ",
		},
		"ticket_ref": "INCIDENT-0101",
		"source_subnet": "10.100.1.50/32",
		"destination_cidr": "0.0.0.0/0",
	}
	not guardrails.emergency_override with input as req
	not guardrails.allow with input as req
	has_violation(guardrails.deny, "BREAKGLASS_RBAC_VIOLATION") with input as req
}
