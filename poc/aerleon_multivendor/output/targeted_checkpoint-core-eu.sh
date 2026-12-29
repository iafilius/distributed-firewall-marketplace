#!/usr/bin/env bash
# ===================================================================
# Check Point R80/R81 mgmt_cli Automated Policy Provisioning Script
# Generated for Policy: enterprise_mesh_security_policy_checkpoint-core-eu
# ===================================================================
set -euo pipefail

echo '>>> [Check Point] Starting API Object Provisioning...'

# --- 1. Network Objects & Hosts ---
mgmt_cli -r true add host name AP_PAYMENT_WEB ipv4-address 10.200.1.50 comments 'Azure PCI Payment Processing Web Gateway' --format json
# Network object PUBLIC_INTERNET maps to built-in 'Any'

# --- 2. Service Objects ---
mgmt_cli -r true add service-tcp name HTTPS port 443 comments 'Secure Web Traffic (TLS)' --format json

# --- 3. Access Rules for Layer: Network ---
mgmt_cli -r true add access-rule layer Network position bottom name ns-inbound-internet-dmz source Any destination AP_PAYMENT_WEB service HTTPS action Accept track.type Log comments 'Inbound DMZ Ingress: Public consumers initiating checkout transactions' --format json
mgmt_cli -r true add access-rule layer Network position bottom name default-deny-all source Any destination Any service Any action Drop track.type Log comments 'Zero-Trust Implicit Drop Baseline' --format json

# --- 4. Publish Changes ---
echo '>>> [Check Point] Publishing session changes...'
mgmt_cli -r true publish --format json
echo '>>> [Check Point] Deployment Complete!'