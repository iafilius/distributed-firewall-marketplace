#!/usr/bin/env bash
# ===================================================================
# Check Point R80/R81 mgmt_cli Automated Policy Provisioning Script
# Generated for Policy: enterprise_mesh_security_policy_checkpoint-core-eu
# ===================================================================
set -euo pipefail

echo '>>> [Check Point] Starting API Object Provisioning...'

# --- 1. Network Objects & Hosts ---
mgmt_cli -r true add host name "AP_BILLING_WEB_1" ipv4-address "203.0.113.10" comments "AWS Production Billing Web Frontend Microservices" --format json
mgmt_cli -r true add host name "AP_BILLING_WEB_2" ipv4-address "203.0.113.11" comments "AWS Production Billing Web Frontend Microservices" --format json
mgmt_cli -r true add host name "AP_BILLING_DB" ipv4-address "10.100.2.10" comments "AWS Aurora MySQL Database Cluster" --format json
mgmt_cli -r true add host name "AP_PAYMENT_WEB" ipv4-address "10.200.1.50" comments "Azure PCI Payment Processing Web Gateway" --format json
mgmt_cli -r true add host name "AP_PAYMENT_DB" ipv4-address "10.200.2.50" comments "Azure SQL Managed Instance (Encrypted Cardholder Data)" --format json
mgmt_cli -r true add host name "SAP_ERP_APP" ipv4-address "10.60.1.50" comments "Private Cloud VMware SAP S/4HANA Application Servers" --format json
mgmt_cli -r true add host name "SAP_ERP_DB" ipv4-address "198.51.200.10" comments "Private Cloud PostgreSQL / HANA Database Cluster" --format json
mgmt_cli -r true add network name "CORP_AUTH_SERVERS" subnet4 "10.50.0.0" mask-length4 24 comments "Corporate Active Directory / Kerberos Authentication Cluster" --format json
mgmt_cli -r true add network name "SEC_MGMT_MONITORING" subnet4 "172.16.10.0" mask-length4 24 comments "Centralized Prometheus, Wazuh & SIEM Telemetry Scrapers" --format json
mgmt_cli -r true add host name "US_LEGACY_MAINFRAME" ipv4-address "192.168.100.50" comments "US East Legacy IBM z16 Mainframe & DB2 Financial Core" --format json
mgmt_cli -r true add network name "PUBLIC_INTERNET" subnet4 "0.0.0.0" mask-length4 0 comments "All external public destinations" --format json

# --- 2. Service Objects ---
mgmt_cli -r true add service-tcp name "HTTPS" port "443" comments "Secure Web Traffic (TLS)" --format json
mgmt_cli -r true add service-tcp name "HTTP" port "80" comments "Cleartext HTTP Traffic" --format json
mgmt_cli -r true add service-tcp name "MYSQL" port "3306" comments "MySQL / Aurora Relational Database" --format json
mgmt_cli -r true add service-tcp name "MSSQL" port "1433" comments "Microsoft SQL Server Database" --format json
mgmt_cli -r true add service-tcp name "POSTGRESQL" port "5432" comments "PostgreSQL / SAP HANA Database Protocol" --format json
mgmt_cli -r true add service-tcp name "SAP_RFC" port "3300" comments "SAP Gateway & RFC Dispatcher Protocol" --format json
mgmt_cli -r true add service-tcp name "IBM_TN3270" port "3270" comments "IBM Mainframe TN3270 Terminal & DB2 Connect" --format json
mgmt_cli -r true add service-tcp name "LDAP_SECURE" port "636" comments "Secure Directory Services (LDAPS)" --format json
mgmt_cli -r true add service-tcp name "PROMETHEUS_NODE_EXPORTER" port "9100" comments "Prometheus Host & Container Telemetry Agent" --format json

# --- 3. Access Rules for Layer: Network ---
mgmt_cli -r true add access-rule layer "Network" position "bottom" name "ns-inbound-internet-dmz" source "PUBLIC_INTERNET" destination "AP_PAYMENT_WEB" service "HTTPS" action "Accept" track.type "Log" comments "Inbound DMZ Ingress: Public consumers initiating checkout transactions" --format json

# --- 4. Publish Changes ---
echo '>>> [Check Point] Publishing session changes...'
mgmt_cli -r true publish --format json
echo '>>> [Check Point] Deployment Complete!'