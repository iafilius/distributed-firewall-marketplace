# Backstage ("Developer Portal Marketplace") IDP Integration Blueprint

This document details how the **Distributed Firewall Marketplace** integrates into your company's internal developer portal (**Backstage**, named "Developer Portal Marketplace").

---

## 1. Technical Verification: Is Backstage Node.js / JavaScript Based?

**Yes.** Spotify Backstage is built 100% on **Node.js, React, and TypeScript**:
* **Frontend UI:** React (TypeScript) using Material-UI components.
* **Backend Plugins:** Node.js (TypeScript) Express-based micro-plugins.

### Critical Architectural Distinction: Plugins vs. Core Engine

You **do NOT** need to rewrite your high-performance state engine, routing graph calculations, or Aerleon/Batfish engines in Node.js.

![Self-Service Developer Marketplace in Spotify Backstage Developer Portal Marketplace](assets/backstage_developer_marketplace.jpg)

Backstage is designed as an **Integration & Experience Layer**. The standard pattern in Backstage is:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              BACKSTAGE IDP PORTAL ("DEVELOPER_PORTAL")                            │
│  ┌──────────────────────────────────────────────────────────────────────────────────┐  │
│  │                     React Frontend Plugin (TypeScript)                           │  │
│  │           - Catalog "Connectivity" Tab on Entity Pages                           │  │
│  │           - Marketplace Search & Request UI                                      │  │
│  │           - Self-Service "Test My Connection" Diagnostic Tool                    │  │
│  └────────────────────────────────────────┬─────────────────────────────────────────┘  │
│                                           │ REST / HTTP                                │
│  ┌────────────────────────────────────────▼─────────────────────────────────────────┐  │
│  │                     Node.js Backend Plugin (TypeScript)                          │  │
│  │           - Auth / Okta token forwarder                                          │  │
│  │           - Backstage Catalog Entity Translator (AP Code <-> EntityRef)          │  │
│  └────────────────────────────────────────┬─────────────────────────────────────────┘  │
└───────────────────────────────────────────┼────────────────────────────────────────────┘
                                            │ REST / gRPC API Calls
                                            ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        CENTRAL STATE ENGINE & COMPOSABLE BACKEND                       │
│                        (Built in Go / Python / Fast Microservices)                      │
│   ┌────────────────────┐    ┌────────────────────┐    ┌─────────────────────────────┐  │
│   │ Central State API  │    │  Batfish / OPA     │    │ Aerleon / Vendor Connectors │  │
│   └────────────────────┘    └────────────────────┘    └─────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. How the Marketplace Fits into Backstage ("Developer Portal Marketplace")

![Zero-Touch 4-Step Self-Service Flow in Spotify Backstage](assets/backstage_developer_journey.jpg)

Backstage provides 4 primary integration touchpoints for the Distributed Firewall Marketplace:

### A. Software Catalog Entity Plugin (`catalog-plugin-firewall`)
Every enterprise application (AP Code) exists in Backstage as a **Component Entity** (e.g. `component:default/billing-service`).

On the component page, we embed a custom **"Network Connectivity" Tab**:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ Backstage Catalog > Component: billing-service (AP-9921)                               │
├───────────┬──────────────┬──────────────────┬──────────────────────────────────────────┤
│ Overview  │ CI/CD Builds │ TechDocs         │ 🔒 Network Connectivity (3 Active Leases) │
└───────────┴──────────────┴──────────────────┴──────────────────────────────────────────┘

 Active Inbound Connections (Services You Provide):
 ┌───────────────┬──────────────────────┬─────────────┬─────────────────┬──────────────┐
 │ Consumer AP   │ Allowed Port         │ Status      │ Ephemeral Lease │ Actions      │
 ├───────────────┼──────────────────────┼─────────────┼─────────────────┼──────────────┤
 │ AP-104 (Pay)  │ 443/TCP (HTTPS)      │ ACTIVE      │ ⏳ 142 Days Left│ [Revoke]     │
 │ AP-208 (Audit)│ 5432/TCP (Postgres)  │ EXPIRING    │ ⚠️ 3 Days Left  │ [Re-Certify] │
 └───────────────┴──────────────────────┴─────────────┴─────────────────┴──────────────┘

 Actions:
  [+ Publish New Service Port]    [+ Request Outbound Connection to Another AP]
```

### B. Dedicated Marketplace Portal (`/connectivity-marketplace`)
A standalone navigation plugin on Developer Portal Marketplace's left sidebar where developers can browse and search for published enterprise services:
* **Service Directory:** Filter by Business Unit, Data Sensitivity (Public, Confidential, PCI-DSS), and Environment (Dev, Test, Prod).
* **1-Click Connection Request:** Choose your AP Code -> Target AP Code -> Reason -> Submit.
* **Approval Dashboard:** Shows pending inbound requests requiring sign-off from the Primary or Delegated Service Owner.

### C. Self-Service Path Debugger Tool ("Test My Connection")

![Synthetic Canary Probing and Self-Service Diagnostic Debugger in Spotify Backstage](assets/canary_probing_and_diagnostics.jpg)

Integrates directly into Backstage's developer tools:
* Developer enters `Source: AP-Billing` and `Target: AP-Payment:443`.
* Backstage calls your backend engine (powered by Batfish + Synthetic Prober).
* Displays a visual step-by-step path trace:
  `AWS VPC (OK) ──► Checkpoint Transit (OK) ──► Azure VNet (PENDING Rule Sync)`

### D. Software Templates (Backstage Scaffolder Integration)
When a developer bootstraps a new microservice using a Backstage Software Template:
1. The template prompts for an **AP Code**.
2. The template automatically registers the new AP Code in the Central Firewall Marketplace.
3. Mandatory platform baseline policies (e.g. OS telemetry, log forwarders) are auto-bound upon creation.

---

## 3. Backstage Technical Implementation Details

### Plugin Structure inside Developer Portal Marketplace
To add this to Backstage, you create two standard Backstage packages in your company's `backstage/plugins` repository:

1. **Frontend Plugin:** `@internal/plugin-firewall-marketplace`
   * Written in React + TypeScript.
   * Renders the Catalog Tab, Marketplace Table, and Diagnostic Tool UI.
   * Uses `@backstage/core-components` for native Backstage look-and-feel.

2. **Backend Plugin:** `@internal/plugin-firewall-marketplace-backend`
   * Written in Node.js + TypeScript (Express framework).
   * Implements Backstage `HttpRouter`.
   * Authenticates developers using their Backstage identity token (OAuth / Okta).
   * Forwards requests to your **Central State Engine REST API**.

---

## 5. ⏪ GitOps Event Replay & Time-Travel Debugger in Developer Portal Marketplace

The Backstage plugin includes a dedicated **"Audit & Time-Travel Ledger"** tab for SecOps, NetOps, and Application Owners:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ Backstage > Network Security Hub > Time-Travel & Event Replay                          │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 📅 Select Snapshot Timestamp: [ 2026-08-23 14:30:00 UTC 🕒 ]   [ ⏪ Reconstruct State ]│
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 📜 IMMUTABLE GITOPS EVENT STREAM:                                                      │
│  • [14:28:12] Commit a8f91c: LEASE_CREATED: AP-BILLING -> AP-PAYMENT (Port 443)      │
│  • [14:28:15] Commit b12c44: BATFISH_SIMULATION: Passed (0 shadowed / 0 leaks)        │
│  • [14:28:22] Commit c34d55: DEPLOYED: Dell SONiC (Leaf-01) & NSX-T DFW (200 OK)      │
│  • [14:30:00] -- SNAPSHOT POSITION -- (Reconstructed 142 Active Leases)               │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 🔍 ACTIONS AVAILABLE AT THIS SNAPSHOT:                                                 │
│  [ 🕵️ Compare Diff with Live Prod ]   [ ⏪ 1-Click Rollback to Snapshot ]   [ 📄 Export Audit ]│
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### Key Capabilities Provided to Developers & SecOps:
1. **Cryptographic Line-of-Sight:** Every connection rule links back to the specific Git commit hash, approval ticket, and Batfish validation proof.
2. **Instant Incident Rollback:** In the event of an outage, authorized operators can trigger a verified rollback directly from Backstage with a single click.
3. **Disaster Recovery Rehydration:** Replays the entire event log into a fresh environment to restore all multi-vendor firewall policies within minutes.
