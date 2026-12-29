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
# Guardrail 1: Environment Isolation (Sandbox -> Prod / PCI denied)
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

# -------------------------------------------------------------------------
# Guardrail 2: Cleartext Ports (80, 23, 21, 69) to Sensitive Zones denied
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

# -------------------------------------------------------------------------
# Guardrail 3: Wildcard 0.0.0.0/0 denied unless Emergency Quarantine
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

# -------------------------------------------------------------------------
# Guardrail 4: Sandbox TTL > 7 days denied; <= 7 days intra-sandbox allowed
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

# -------------------------------------------------------------------------
# Guardrail 5: Production missing ticket_ref denied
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

test_guardrail5_prod_omitted_ticket_ref_denied if {
	req := {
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
	not guardrails.allow with input as req
	denies := guardrails.deny with input as req
	has_violation(denies, "COMPLIANCE_ERROR")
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

test_inter_zone_prod_disallowed_protocol_denied_by_default_deny if {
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
}

# -------------------------------------------------------------------------
# Guardrail 6: Emergency Break-Glass RBAC Enforcement
# -------------------------------------------------------------------------
test_emergency_override_permits_verified_secops_breakglass_with_incident_ticket if {
	req := {
		"request_id": "TEST-EMERG-01",
		"consumer_app": "INFECTED_HOST_ISOLATION",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "ALL_TARGET_ZONES",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "IP",
		"port": 0,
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
	guardrails.allow with input as req
	guardrails.emergency_override with input as req
	count(guardrails.deny) == 0 with input as req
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
		"lease_duration_days": 1,
		"is_emergency_quarantine": true,
		"ticket_ref": "",
		"source_subnet": "10.100.1.50/32",
		"destination_cidr": "0.0.0.0/0",
	}
	not guardrails.emergency_override with input as unauthenticated_req
	not guardrails.allow with input as unauthenticated_req
	some msg in guardrails.deny with input as unauthenticated_req
	contains(msg, "BREAKGLASS_RBAC_VIOLATION")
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
	some msg in guardrails.deny with input as wrong_role_req
	contains(msg, "BREAKGLASS_RBAC_VIOLATION")
}

test_guardrail6_missing_incident_prefix_denied if {
	bad_ticket_req := {
		"request_id": "TEST-EMERG-BAD-TICKET",
		"consumer_app": "INFECTED_HOST_ISOLATION",
		"consumer_zone": "ZONE_AWS_PROD",
		"provider_app": "ALL_TARGET_ZONES",
		"provider_zone": "ZONE_AWS_PROD",
		"protocol": "IP",
		"port": 0,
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
	some msg in guardrails.deny with input as bad_ticket_req
	contains(msg, "BREAKGLASS_RBAC_VIOLATION")
}
