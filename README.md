# Universal Multi-Platform Distributed Self-Service Firewall Marketplace

Enterprise Architecture Specification & Runnable POC: Zero-Trust Composable Distributed Firewall Marketplace with Aerleon Multi-Vendor Compilation, In-Browser OPA WebAssembly, Pluggable Enforcement Drivers (Illumio, NSX-T, Cilium eBPF), and Multi-Cloud Self-Service Governance.

---

## 📚 Repository Architecture Documents

* 📄 [**Universal Firewall Marketplace Whitepaper**](docs/universal_firewall_marketplace_whitepaper.md)
* 📄 [**Composable Architecture Blueprint**](docs/composable_architecture_blueprint.md)
* 📄 [**Aerleon Architecture And Success Stories**](docs/aerleon_architecture_and_success_stories.md)
* 📄 [**Backstage Developer Portal Integration**](docs/backstage_developer_portal_integration.md)
* 📄 [**Opa Webassembly High Speed Evaluation Guide**](docs/opa_webassembly_high_speed_evaluation_guide.md)
* 📄 [**Distributed Firewall Solutions Matrix**](docs/distributed_firewall_solutions_matrix.md)
* 📄 [**Illumio Integration And Ssot Architecture Evaluation**](docs/illumio_integration_and_ssot_architecture_evaluation.md)
* 📄 [**Nsxt Enterprise Dfw Mechanics And Aerleon Guide**](docs/nsxt_enterprise_dfw_mechanics_and_aerleon_guide.md)

---

## 🖼️ Included Architecture Diagrams

All diagrams are available in high-definition presentation format (`.jpg`), deterministic vector format (`.svg`), and plain-text Mermaid SSoT (`.mmd`):
* Directory: [`docs/assets/`](docs/assets/) and [`docs/diagrams/`](docs/diagrams/)

---

## 🚀 Runnable Multi-Vendor & Pluggable Enforcement POC

Execute the multi-vendor policy compilation, sub-millisecond OPA WebAssembly guardrail evaluation, and pluggable enforcement drivers (`IEnforcementDriver` for Illumio, VMware NSX-T, and Aerleon):

```bash
# 1. Run Multi-Vendor Compilation & Topology Routing Demo
python3 poc/aerleon_multivendor/run_demo.py

# 2. Run Sub-Millisecond OPA WebAssembly Guardrail Benchmark
python3 poc/aerleon_multivendor/run_opa_demo.py

# 3. Run Pluggable Enforcement Drivers (Illumio 4D RAEL, NSX-T DFW, Closed-Loop Telemetry)
python3 poc/aerleon_multivendor/run_drivers_demo.py
```

---

## 🏛️ Tier L Architecture-as-Code & Fitness Gates

* 🧭 [**Architecture Hub (`docs/architecture/README.md`)**](docs/architecture/README.md) — Complete 12-section `arc42` architecture, 7 MADR 4.0 ADRs (with Rejected Options & Re-Check Triggers), pure-vector PlantUML C4/DDD/Sequence SVGs, vendor-neutral ArchiMate 3.2 XML, Day-2 State-Transition Matrices, and STRIDE Threat & Sink Map.
* 📊 [**Deterministic Status & Capability Summary**](docs/architecture/status_and_capability_summary.md)

```bash
# Run OPA Rego unit tests, Architecture Drift Gate, Deterministic Status Check & Pytest Suite
opa test poc/aerleon_multivendor/policies policies -v
python3 scripts/verify_architecture_drift.py
python3 scripts/generate_status_summary.py --check
pytest tests -v
```
