# Dual-Format Vendor-Neutral ArchiMate 3.2 Model

This directory contains the **Tier L Enterprise Architecture Model** for the **Universal Distributed Firewall Marketplace** in a dual-format, strictly vendor-neutral representation:

1. **Open Group ArchiMate 3.2 Open Exchange Format XML:** [distributed_firewall_marketplace.archimate.xml](./distributed_firewall_marketplace.archimate.xml)
   - Uses exclusively the standard Open Group namespaces (`http://www.opengroup.org/xsd/archimate/3.0/`, `http://www.w3.org/2001/XMLSchema-instance`, and `xml:lang`).
   - Zero proprietary vendor or modeling-tool extensions, ensuring clean round-trip import into **Archi**, **BiZZdesign HoriZZon**, **Sparx Enterprise Architect**, and **LeanIX**.
   - Includes **4 mathematically non-overlapping layouted `<view>` diagrams** (`view-strategy-operating`, `view-application-ddd`, `view-technology-enforcement`, and `view-migration-gates`).
2. **Pure-Vector PlantUML Viewpoints (`views/*.puml` + `*.svg`):** Compiled offline to pure-vector SVGs (zero `<foreignObject>` tags) for direct embedding in Markdown portals and WeasyPrint A4 executive PDFs.

---

## Viewpoint Catalog

| Viewpoint | Source & Rendered Vector | Architectural Focus |
| :--- | :--- | :--- |
| **View 1: Operating Model** | [view_01_operating_model.puml](./views/view_01_operating_model.puml) / [SVG](./views/view_01_operating_model.svg) | Product Portfolio (Products A/B/C), Explicit Two-Layer Support Boundary (Layer 1 Vendor ProSupport vs. Layer 2 Platform/OSS Maintainer), and 4-Gate Enterprise Adoption Model. |
| **View 2: Application Landscape** | [view_02_application_landscape.puml](./views/view_02_application_landscape.puml) / [SVG](./views/view_02_application_landscape.svg) | Core Application Components (`OpaGuardrailEvaluator`, `NautobotSSoTResolver`, `TopologyRouter`, `MigrationBridge`, `EnforcementManager`, `TelemetryEngine`, Publication Exporter), Data Objects, and the `IEnforcementDriver` Anti-Corruption Layer. |
| **View 3: Technology & Roadmap** | [view_03_technology_and_roadmap.puml](./views/view_03_technology_and_roadmap.puml) / [SVG](./views/view_03_technology_and_roadmap.svg) | Control-plane runtimes (OPA Wasm, GitOps/CI, Batfish AST, Nautobot SSoT, Telemetry/SIEM), all 8 compiled Enforcement Targets plus Illumio Core PCE/VEN, and Migration WorkPackages (`WP-1` through `WP-4`). |

---

## Standardized Maintenance Properties (Impact-Analysis Graph)

Every core `ApplicationComponent`, `ApplicationInterface`, `DataObject`, `Node`, `SystemSoftware`, and `WorkPackage` in `distributed_firewall_marketplace.archimate.xml` carries **5 standardized `<properties>`** that bind the enterprise architecture model directly to live repository files, ADRs, and executable verification commands:

| Property ID | Name | Purpose & CI Semantic Validation |
| :--- | :--- | :--- |
| `prop-repo-path` | `repo_path` | Exact repository-relative path(s) owning the element; verified against disk by `verify-hygiene`. |
| `prop-owner-role` | `owner_role` | Explicit Layer 1 (Vendor) vs. Layer 2 (Platform/SecOps/NetOps) operational owner. |
| `prop-adr-refs` | `adr_refs` | Cross-references to MADR 4.0 decisions (`ADR-001` through `ADR-007`). |
| `prop-lifecycle-scope` | `lifecycle_scope` | Day-1 / Day-2 lifecycle phase and service boundary (`SVC-01` through `SVC-08`). |
| `prop-verification-gate` | `verification_gate` | Executable command or OpenSpec gate verifying the element's contract. |

### Example Impact-Analysis Query (Python stdlib)

List every ArchiMate element impacted by a change to `ADR-004` or `poc/aerleon_multivendor/src/drivers/`:

```bash
python3 -c '
import xml.etree.ElementTree as ET
ns = {"a": "http://www.opengroup.org/xsd/archimate/3.0/"}
root = ET.parse("docs/architecture/archimate/distributed_firewall_marketplace.archimate.xml").getroot()
pdefs = {p.attrib["identifier"]: p.findtext("a:name", namespaces=ns) for p in root.findall("./a:propertyDefinitions/a:propertyDefinition", ns)}
for el in root.findall("./a:elements/a:element", ns):
    props = {pdefs[p.attrib["propertyDefinitionRef"]]: p.findtext("a:value", namespaces=ns) for p in el.findall("./a:properties/a:property", ns)}
    if "ADR-004" in props.get("adr_refs", ""):
        eid = el.attrib["identifier"]
        ename = el.findtext("a:name", namespaces=ns)
        rpath = props.get("repo_path")
        print(f"{eid:16s} | {ename:44s} | {rpath}")
'
```

---

## Importing into EA Modeling Tools

- **Archi (Open Source):** `File -> Import -> Open Exchange File...` -> select `distributed_firewall_marketplace.archimate.xml`.
- **BiZZdesign HoriZZon / Enterprise Studio:** `File -> Import -> ArchiMate Open Exchange Format (.xml)`.
- **Sparx Enterprise Architect:** `Publish -> Model Exchange -> Import -> ArchiMate Open Exchange`.
