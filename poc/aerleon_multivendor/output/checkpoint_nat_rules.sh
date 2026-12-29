#!/usr/bin/env bash
# ===================================================================
# Check Point R80/R81 mgmt_cli Automated NAT Rule Provisioning Script
# Generated for Package: standard
# ===================================================================
set -euo pipefail

echo '>>> [Check Point NAT] Starting NAT Rulebase Provisioning...'

# NAT Rule 1: DNAT Inbound Port Translation for dnat-payment-gateway-vip
mgmt_cli -r true add nat-rule package standard position bottom name dnat-payment-gateway-vip method static original-source Any original-destination 192.168.200.50 original-service HTTPS translated-source Original translated-destination 10.100.1.10 translated-service 8443 comments 'Expose Payment Gateway via Transit VIP with Port Translation (443 -> 8443)' --format json
# NAT Rule 2: SNAT Egress Masquerade for snat-billing-to-external-partner
mgmt_cli -r true add nat-rule package standard position bottom name snat-billing-to-external-partner method hide original-source 10.100.1.0/24 original-destination 203.0.113.0/24 original-service HTTPS translated-source 198.51.100.25 translated-destination Original translated-service Original comments 'Hide internal IP range when calling external partner APIs' --format json
# NAT Rule 3: 1:1 Static NAT (Bidirectional) for static-1to1-auth-cluster
mgmt_cli -r true add nat-rule package standard position bottom name static-1to1-auth-cluster-outbound method static original-source 10.50.0.15 original-destination Any original-service Any translated-source 198.51.100.15 translated-destination Original translated-service Original comments 'Bi-directional 1:1 Static NAT for Auth Sync' --format json
mgmt_cli -r true add nat-rule package standard position bottom name static-1to1-auth-cluster-inbound method static original-source Any original-destination 198.51.100.15 original-service Any translated-source Original translated-destination 10.50.0.15 translated-service Original comments 'Bi-directional 1:1 Static NAT for Auth Sync' --format json

echo '>>> [Check Point NAT] Publishing NAT session changes...'
mgmt_cli -r true publish --format json
echo '>>> [Check Point NAT] Provisioning Complete!'