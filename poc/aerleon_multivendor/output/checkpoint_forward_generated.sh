#!/usr/bin/env bash
# ===================================================================
# Check Point R80/R81 mgmt_cli Automated Policy Provisioning Script
# Generated for Policy: marketplace_connectivity_rules
# ===================================================================
set -euo pipefail

echo '>>> [Check Point] Starting API Object Provisioning...'

# --- 1. Network Objects & Hosts ---
mgmt_cli -r true add host name "AP_BILLING_PROD_1" ipv4-address "203.0.113.10" comments "Production Billing Services Workloads" --format json
mgmt_cli -r true add host name "AP_BILLING_PROD_2" ipv4-address "203.0.113.11" comments "Production Billing Services Workloads" --format json
mgmt_cli -r true add host name "AP_PAYMENT_GATEWAY" ipv4-address "10.200.5.50" comments "PCI-Compliant Payment Gateway VIP" --format json
mgmt_cli -r true add network name "CORP_AUTH_SERVERS" subnet4 "10.50.0.0" mask-length4 24 comments "Active Directory / Kerberos Authentication Cluster" --format json
mgmt_cli -r true add network name "SEC_MGMT_MONITORING" subnet4 "172.16.10.0" mask-length4 24 comments "Centralized Prometheus & SIEM Forwarders" --format json
mgmt_cli -r true add network name "PUBLIC_INTERNET" subnet4 "0.0.0.0" mask-length4 0 comments "All external public destinations" --format json

# --- 2. Service Objects ---
mgmt_cli -r true add service-tcp name "HTTPS" port "443" comments "Secure Web Traffic" --format json
mgmt_cli -r true add service-tcp name "POSTGRESQL" port "5432" comments "Database Access" --format json
mgmt_cli -r true add service-tcp name "LDAP_SECURE" port "636" comments "Secure Directory Services" --format json
mgmt_cli -r true add service-tcp name "PROMETHEUS_NODE_EXPORTER" port "9100" comments "Telemetry Metrics Scraper" --format json
mgmt_cli -r true add service-udp name "DNS" port "53" comments "Domain Name Resolution" --format json

# --- 3. Access Rules for Layer: Network ---
mgmt_cli -r true add access-rule layer "Network" position "bottom" name "allow-billing-to-payment" source "AP_BILLING_PROD" destination "AP_PAYMENT_GATEWAY" service "HTTPS" action "Accept" track.type "Log" comments "AP-Billing connecting to AP-Payment Gateway (Lease TTL: 180 Days)" --format json
mgmt_cli -r true add access-rule layer "Network" position "bottom" name "allow-auth-services" source "AP_BILLING_PROD" "AP_PAYMENT_GATEWAY" destination "CORP_AUTH_SERVERS" service "LDAP_SECURE" action "Accept" track.type "Log" comments "Mandatory Platform Baseline: Auth access" --format json
mgmt_cli -r true add access-rule layer "Network" position "bottom" name "allow-monitoring-scraping" source "SEC_MGMT_MONITORING" destination "AP_BILLING_PROD" "AP_PAYMENT_GATEWAY" service "PROMETHEUS_NODE_EXPORTER" action "Accept" track.type "Log" comments "Centralized Telemetry Ingestion" --format json
mgmt_cli -r true add access-rule layer "Network" position "bottom" name "default-deny-all" source "Any" destination "Any" service "Any" action "Drop" track.type "Log" comments "Zero-Trust Default Drop" --format json

# --- 4. Publish Changes ---
echo '>>> [Check Point] Publishing session changes...'
mgmt_cli -r true publish --format json
echo '>>> [Check Point] Deployment Complete!'