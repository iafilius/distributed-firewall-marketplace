# Aerleon Multi-Vendor Firewall, NAT & Two-Tier Routing Orchestrator

This proof-of-concept demonstrates how a **Platform-Agnostic Policy Model (Aerleon-compatible)** combined with an intelligent **Two-Tier Routing Graph Engine** solves enterprise-scale multi-vendor firewall and security group management:

1. **Two-Tier Topology Routing (East-West & North-South):** Automatically differentiates between local host/container microsegmentation and multi-hop routed perimeter transit, ensuring rules are installed **ONLY on traversed enforcement points** (protecting hardware TCAM and eliminating rule sprawl).
2. **8-Platform Multi-Vendor Compilation:** Compiles high-level YAML policies into native configuration artifacts for:
   - **VMware NSX-T 3.x/4.x DFW** (Policy API JSON)
   - **AWS Security Groups** (EC2 Ingress JSON)
   - **Azure NSG** (ARM SecurityRules JSON)
   - **Check Point R80/R81** (`mgmt_cli` Bash Script)
   - **Cisco IOS / IOS-XE** (Extended ACL CLI)
   - **AWS Network Firewall** (5-Tuple RuleGroup JSON)
   - **Azure Firewall** (RuleCollectionGroup JSON)
   - **Palo Alto Networks** (PAN-OS `set` CLI commands)
3. **Perimeter NAT Compilation:** Compiles high-level DNAT, SNAT, and Static 1:1 NAT into Check Point CLI scripts and VMware NSX-T Tier-0 Gateway JSON.
4. **Composable Vendor Migration (Check Point ➔ VMware NSX-T):** Ingests an existing Check Point rulebase export, translates it into the vendor-agnostic data model, and re-compiles it directly into **VMware NSX-T Distributed Firewall (DFW)** rules.

---

## 🏗️ Professional Multi-Vendor Architecture Diagram

```mermaid
%%{init: {'theme': 'base', 'themeVariables': { 'primaryColor': '#1e293b', 'primaryTextColor': '#f8fafc', 'primaryBorderColor': '#3b82f6', 'lineColor': '#60a5fa', 'secondaryColor': '#0f172a', 'tertiaryColor': '#1e1e2e'}}}%%
flowchart TB
    subgraph INGRESS_EGRESS ["🌐 Public Perimeter & Ingress"]
        INTERNET["🌍 External Internet / Public Consumers<br/><code>0.0.0.0/0</code>"]
        CHECKPOINT["🛡️ Check Point R80/R81 Quantum Gateway<br/><b>[North-South Core]</b><br/><i>targeted_checkpoint-core-eu.sh</i>"]
    end

    subgraph TRANSIT_BACKBONE ["🏢 Corporate Transit Hub & Backbone (Frankfurt DC)"]
        AUTH["🔑 Active Directory / LDAP<br/><code>10.50.0.0/24</code>"]
        SIEM["📊 Prometheus & SIEM Telemetry<br/><code>172.16.10.0/24</code>"]
        CISCO["🔀 Cisco IOS-XE Backbone Router<br/><b>[North-South WAN Edge]</b><br/><i>targeted_cisco-core-router.txt</i>"]
    end

    subgraph AWS_CLOUD ["☁️ AWS Europe (Ireland) VPC"]
        AWS_NFW["🔥 AWS Network Firewall<br/><b>[North-South Inspection VPC]</b><br/><i>targeted_aws-network-firewall-eu.json</i>"]
        AWS_SG["🔒 AWS Security Groups<br/><b>[East-West Microseg]</b><br/><i>targeted_aws-nsg-billing.json</i>"]
        AWS_WEB["💻 AP_BILLING_WEB<br/><code>203.0.113.10/32</code>"]
        AWS_DB["🗄️ AP_BILLING_DB<br/><code>10.100.2.10/32</code>"]
        AWS_WEB -->|MySQL / 3306| AWS_DB
    end

    subgraph AZURE_CLOUD ["☁️ Azure West Europe VNet"]
        AZ_FW["🔥 Azure Firewall Hub<br/><b>[North-South Hub VNet]</b><br/><i>targeted_azure-firewall-eu.json</i>"]
        AZ_NSG["🔒 Azure NSG Subnets<br/><b>[East-West Microseg]</b><br/><i>targeted_azure-nsg-payment.json</i>"]
        AZ_WEB["💳 AP_PAYMENT_WEB<br/><code>10.200.1.50/32</code>"]
        AZ_DB["🗄️ AP_PAYMENT_DB<br/><code>10.200.2.50/32</code>"]
        AZ_WEB -->|MSSQL / 1433| AZ_DB
    end

    subgraph PRIVATE_CLOUD ["🏛️ Frankfurt Private Cloud (On-Premises)"]
        NSXT_DFW["⚡ VMware NSX-T DFW<br/><b>[East-West Hypervisor DFW]</b><br/><i>targeted_nsxt-dfw-overlay.json</i>"]
        SAP_APP["⚙️ SAP S/4HANA App<br/><code>10.60.1.50/32</code>"]
        SAP_DB["🗄️ HANA / Postgres DB<br/><code>198.51.200.10/32</code>"]
        SAP_APP -->|PostgreSQL / 5432| SAP_DB
    end

    subgraph US_LEGACY_DC ["🏢 US East Legacy Data Center"]
        PALOALTO["🛡️ Palo Alto Networks NGFW<br/><b>[North-South WAN Edge]</b><br/><i>targeted_paloalto-us-east.set</i>"]
        MAINFRAME["🖥️ IBM z16 Mainframe / DB2<br/><code>192.168.100.50/32</code>"]
    end

    %% Flow connections
    INTERNET ==>|HTTPS / 443 Inbound DNAT| CHECKPOINT
    CHECKPOINT ==> AZ_FW
    AZ_FW ==> AZ_NSG ==> AZ_WEB

    AWS_WEB -.->|HTTPS / 443 Cross-Cloud API| AWS_SG
    AWS_SG -.-> AWS_NFW -.-> AZ_FW -.-> AZ_NSG -.-> AZ_WEB

    AWS_WEB -.->|SAP RFC / 3300 Hybrid Transit| AWS_SG
    AWS_SG -.-> AWS_NFW -.-> CISCO -.-> NSXT_DFW -.-> SAP_APP

    SAP_APP -.->|IBM TN3270 / 3270 Transatlantic WAN| NSXT_DFW
    NSXT_DFW -.-> CISCO -.-> PALOALTO -.-> MAINFRAME

    SIEM ==>|Prometheus / 9100 Global Telemetry Scraping| AWS_WEB
    SIEM ==>|Prometheus / 9100 Global Telemetry Scraping| AZ_WEB
    SIEM ==>|Prometheus / 9100 Global Telemetry Scraping| SAP_APP
    SIEM ==>|Prometheus / 9100 Global Telemetry Scraping| MAINFRAME

    classDef aws fill:#ff9900,stroke:#232f3e,stroke-width:2px,color:#000;
    classDef azure fill:#0078d4,stroke:#002050,stroke-width:2px,color:#fff;
    classDef vmware fill:#607044,stroke:#2e3c1a,stroke-width:2px,color:#fff;
    classDef core fill:#475569,stroke:#1e293b,stroke-width:2px,color:#fff;
    classDef paloalto fill:#fa582d,stroke:#7c1a00,stroke-width:2px,color:#fff;
    classDef checkpoint fill:#e91e63,stroke:#880e4f,stroke-width:2px,color:#fff;
    classDef cisco fill:#049fd9,stroke:#013a52,stroke-width:2px,color:#fff;

    class AWS_NFW,AWS_SG,AWS_WEB,AWS_DB aws;
    class AZ_FW,AZ_NSG,AZ_WEB,AZ_DB azure;
    class NSXT_DFW,SAP_APP,SAP_DB vmware;
    class AUTH,SIEM core;
    class PALOALTO,MAINFRAME paloalto;
    class CHECKPOINT checkpoint;
    class CISCO cisco;
```

---

## 📁 Directory Structure

```
poc/aerleon_multivendor/
├── README.md                           # Comprehensive documentation & architecture guide
├── run_demo.py                         # Single executable orchestration entrypoint
├── policies/                           # Platform-Agnostic Source Files (Aerleon Model)
│   ├── networks.yaml                   # Network CIDRs & Host definitions
│   ├── services.yaml                   # L4 TCP/UDP Port definitions
│   ├── policies.yaml                   # Agnostic security rule definitions (EW + NS)
│   └── nat_policies.yaml               # Agnostic NAT definitions (DNAT, SNAT, 1:1 NAT)
├── data/
│   ├── routing_topology.json           # Two-Tier Topology Graph & Zone Adjacencies
│   └── checkpoint_sample_rulebase.json # Mock Check Point show-access-rulebase export
├── src/
│   ├── models.py                       # Dataclass representations for rules, objects, NAT
│   ├── topology_router.py              # Two-Tier Graph Solver (East-West & North-South)
│   ├── checkpoint_exporter.py          # Check Point mgmt_cli Bash generator
│   ├── cisco_exporter.py               # Cisco IOS/IOS-XE Extended ACL generator
│   ├── paloalto_exporter.py            # Palo Alto PAN-OS CLI 'set' generator
│   ├── aws_exporter.py                 # AWS Security Group & Network Firewall generator
│   ├── azure_exporter.py               # Azure NSG & Azure Firewall generator
│   ├── nsxt_exporter.py                # VMware NSX-T DFW Policy API JSON generator
│   ├── nat_exporter.py                 # Perimeter NAT script & JSON generator
│   ├── checkpoint_importer.py          # Ingests Check Point JSON into Agnostic model
│   └── migration_bridge.py             # Orchestrator running the complete pipeline
└── output/                             # Generated native artifacts
    ├── enforcement_routing_plan.json   # Full path resolution audit per rule
    ├── targeted_aws-nsg-billing.json            # 5 Rules Installed (AWS SG Ingress)
    ├── targeted_aws-network-firewall-eu.json    # 4 Rules Installed (AWS NW Firewall)
    ├── targeted_azure-nsg-payment.json          # 5 Rules Installed (Azure NSG)
    ├── targeted_azure-firewall-eu.json          # 4 Rules Installed (Azure Firewall)
    ├── targeted_nsxt-dfw-overlay.json           # 5 Rules Installed (VMware NSX-T DFW)
    ├── targeted_checkpoint-core-eu.sh           # 1 Rules Installed (Check Point mgmt_cli)
    ├── targeted_cisco-core-router.txt           # 4 Rules Installed (Cisco IOS Extended ACL)
    ├── targeted_paloalto-us-east.set            # 2 Rules Installed (Palo Alto PAN-OS set)
    ├── checkpoint_nat_rules.sh                  # Perimeter NAT commands
    ├── nsxt_nat_rules.json                      # Tier-0 Gateway NAT rules
    └── nsxt_migrated_from_checkpoint.json       # Reverse Migrated NSX-T DFW Policy
```

---

## 🚀 How to Run the Demo

From the root of the workspace:

```bash
python3 poc/aerleon_multivendor/run_demo.py
```

### Verified Execution Output:

```text
==================================================================
🔥 Aerleon Multi-Vendor Orchestrator (East-West & North-South)
==================================================================

[Step 1] Loading Platform-Agnostic Policy Definitions (YAML)...
  -> Loaded 10 Networks, 9 Services, 10 Security Rules, 3 NAT Rules.

------------------------------------------------------------------
🌐 Two-Tier Routing Topology & Path Finding Engine (routing_topology.json)
------------------------------------------------------------------
  -> Loaded Topology: 6 Zones & 8 Enforcement Points.

[Step 2] Calculating Traversed Firewalls per Rule (East-West & North-South):
  • Rule 'ew-aws-billing-web-to-db':
      Traversed Firewalls: ['aws-nsg-billing']
  • Rule 'ew-azure-payment-web-to-db':
      Traversed Firewalls: ['azure-nsg-payment']
  • Rule 'ew-nsxt-sap-app-to-db':
      Traversed Firewalls: ['nsxt-dfw-overlay']
  • Rule 'ns-aws-billing-to-azure-payment':
      Traversed Firewalls: ['aws-network-firewall-eu', 'aws-nsg-billing', 'azure-firewall-eu', 'azure-nsg-payment']
  • Rule 'ns-aws-billing-to-sap-erp':
      Traversed Firewalls: ['aws-network-firewall-eu', 'aws-nsg-billing', 'cisco-core-router', 'nsxt-dfw-overlay']
  • Rule 'ns-sap-erp-to-us-mainframe':
      Traversed Firewalls: ['cisco-core-router', 'nsxt-dfw-overlay', 'paloalto-us-east']
  • Rule 'ns-global-auth-access':
      Traversed Firewalls: ['aws-network-firewall-eu', 'aws-nsg-billing', 'azure-firewall-eu', 'azure-nsg-payment', 'cisco-core-router', 'nsxt-dfw-overlay']
  • Rule 'ns-global-telemetry-ingestion':
      Traversed Firewalls: ['aws-network-firewall-eu', 'aws-nsg-billing', 'azure-firewall-eu', 'azure-nsg-payment', 'cisco-core-router', 'nsxt-dfw-overlay', 'paloalto-us-east']
  • Rule 'ns-inbound-internet-dmz':
      Traversed Firewalls: ['azure-firewall-eu', 'azure-nsg-payment', 'checkpoint-core-eu']
  • Rule 'default-deny-all':
      Traversed Firewalls: Perimeter / Direct Drop
  -> Saved Full Routing Plan: output/enforcement_routing_plan.json

[Step 3] Generating Targeted Multi-Vendor Configurations:
  • [aws-nsg-billing] AWS Security Groups [EAST_WEST] (AWS Ireland): 5 Rules Installed
  • [aws-network-firewall-eu] AWS Network Firewall [NORTH_SOUTH] (AWS Ireland): 4 Rules Installed
  • [azure-nsg-payment] Azure NSG [EAST_WEST] (Azure West Europe): 5 Rules Installed
  • [azure-firewall-eu] Azure Firewall [NORTH_SOUTH] (Azure West Europe): 4 Rules Installed
  • [nsxt-dfw-overlay] VMware NSX-T DFW [EAST_WEST] (Frankfurt Private Cloud): 5 Rules Installed
  • [checkpoint-core-eu] Check Point R80/R81 [NORTH_SOUTH] (Frankfurt Transit Core): 1 Rules Installed
  • [cisco-core-router] Cisco IOS/IOS-XE [NORTH_SOUTH] (Corporate Backbone WAN Edge): 4 Rules Installed
  • [paloalto-us-east] Palo Alto Networks [NORTH_SOUTH] (US East Data Center): 2 Rules Installed

[Step 4] Compiling NAT Rules for Perimeter Gateways...
  -> Generated Check Point & NSX-T Tier-0 Gateway NAT Rules.

------------------------------------------------------------------
🔄 Composable Vendor Migration: Check Point ➔ VMware NSX-T
------------------------------------------------------------------
[Step 5] Ingesting Check Point Rulebase Export: checkpoint_sample_rulebase.json...
  -> Imported 6 Objects & 4 Rules from Check Point.
  -> Generated Migrated NSX-T Policy: output/nsxt_migrated_from_checkpoint.json

==================================================================
✅ Full PoC with East-West & North-South Multi-Vendor Orchestration Completed!
==================================================================
```

---

## 📊 Summary of Native Multi-Vendor Outputs

| Enforcement Point | Vendor Platform | Tier | Generated File | Dialect / Structure |
| :--- | :--- | :--- | :--- | :--- |
| **`aws-nsg-billing`** | AWS Security Groups | East-West | [`targeted_aws-nsg-billing.json`](output/targeted_aws-nsg-billing.json) | EC2 `AuthorizeSecurityGroupIngress` JSON |
| **`aws-network-firewall-eu`** | AWS Network Firewall | North-South | [`targeted_aws-network-firewall-eu.json`](output/targeted_aws-network-firewall-eu.json) | 5-Tuple Stateful RuleGroup JSON |
| **`azure-nsg-payment`** | Azure NSG | East-West | [`targeted_azure-nsg-payment.json`](output/targeted_azure-nsg-payment.json) | ARM `Microsoft.Network/networkSecurityGroups` JSON |
| **`azure-firewall-eu`** | Azure Firewall | North-South | [`targeted_azure-firewall-eu.json`](output/targeted_azure-firewall-eu.json) | Azure `FirewallPolicyRuleCollectionGroup` JSON |
| **`nsxt-dfw-overlay`** | VMware NSX-T 3.x/4.x | East-West | [`targeted_nsxt-dfw-overlay.json`](output/targeted_nsxt-dfw-overlay.json) | NSX-T Policy API SecurityPolicy JSON |
| **`checkpoint-core-eu`** | Check Point R80/R81 | North-South | [`targeted_checkpoint-core-eu.sh`](output/targeted_checkpoint-core-eu.sh) | Check Point `mgmt_cli` Bash script |
| **`cisco-core-router`** | Cisco IOS / IOS-XE | North-South | [`targeted_cisco-core-router.txt`](output/targeted_cisco-core-router.txt) | `ip access-list extended` CLI |
| **`paloalto-us-east`** | Palo Alto Networks | North-South | [`targeted_paloalto-us-east.set`](output/targeted_paloalto-us-east.set) | PAN-OS `set rulebase security rules` CLI |
