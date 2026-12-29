"""
Tier L Architecture-as-Code Fitness & Negative-Mutation Test Suite

Proves that scripts/verify_architecture_drift.py and scripts/generate_status_summary.py
enforce every Tier L invariant and FAIL LOUDLY on single-defect mutations in tmp_path:
  1. Removing '## Re-Check / Invalidation Triggers' from an ADR
  2. Unregistered ADR missing from adr/README.md
  3. Injecting WeasyPrint-unsafe Unicode U+2194 arrow into Markdown
  4. Injecting PDF-unsafe <foreignObject> into an SVG (or missing .svg for .puml)
  5. Injecting private RFC 1918 lab IP (192.168.1.10) into architecture docs
  6. Injecting corporate/internal privacy leak patterns into architecture docs
  7. Injecting a broken relative Markdown link
  8. Breaking an ArchiMate 3.2 XML repo_path
  9. Citing a nonexistent ADR-999 in ArchiMate 3.2 XML adr_refs
  10. Omitting any of the 5 mandatory maintenance properties on a core ArchiMate element
  11. Creating overlapping sibling <node> boxes in an ArchiMate <view>
  12. Injecting a proprietary XML namespace into ArchiMate 3.2 XML
  13. Deterministic byte-for-byte --write / --check enforcement in generate_status_summary.py
  14. Live repository architecture drift check (runs automatically once docs/architecture exists)
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Dict

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_status_summary as status_gen  # noqa: E402
from verify_architecture_drift import (  # noqa: E402
    MANDATORY_MAINTENANCE_PROPERTIES,
    VENDOR_EXPORTER_MODULES,
    verify_architecture_drift,
)


def _valid_adr_content(adr_id: str, title: str) -> str:
    return (
        f"# {adr_id}: {title}\n\n"
        "- Status: Accepted\n"
        "- Date: 2026-01-15\n\n"
        "## Context and Problem Statement\n\n"
        "Describe the neutral enterprise architecture context.\n\n"
        "## Decision Drivers\n\n"
        "- Determinism and multi-vendor portability.\n\n"
        "## Considered Options\n\n"
        "- Option A: Declarative intent compilation.\n"
        "- Option B: Manual CLI changes.\n\n"
        "## Decision Outcome\n\n"
        "Chosen option: Option A.\n\n"
        "## Consequences\n\n"
        "- Positive: Reproducible outputs.\n"
        "- Negative: Requires CI validation.\n\n"
        "## Re-Check / Invalidation Triggers\n\n"
        "- Revisit if target platform count drops below two vendors.\n"
    )


def _valid_archimate_xml(
    *,
    repo_path: str = "poc/aerleon_multivendor/src/topology_router.py",
    adr_refs: str = "ADR-001",
    omit_prop: str | None = None,
    omit_iface_prop: str | None = None,
    overlap_nodes: bool = False,
    proprietary_ns: bool = False,
    mismatch_connection_endpoints: bool = False,
) -> str:
    props_map: Dict[str, tuple[str, str]] = {
        "p-repo": ("repo_path", repo_path),
        "p-owner": ("owner_role", "Platform Architecture"),
        "p-adrs": ("adr_refs", adr_refs),
        "p-life": ("lifecycle_scope", "runtime"),
        "p-gate": ("verification_gate", "pytest tests/test_poc_topology_and_exporters.py"),
    }

    prop_entries = []
    for pid, (pname, pval) in props_map.items():
        if pname == omit_prop:
            continue
        prop_entries.append(
            f'        <property propertyDefinitionRef="{pid}"><value>{pval}</value></property>'
        )
    props_xml = "\n".join(prop_entries)

    iface_props_map: Dict[str, tuple[str, str]] = {
        "p-repo": ("repo_path", "poc/aerleon_multivendor/src/drivers/illumio.py"),
        "p-owner": ("owner_role", "Platform Core"),
        "p-adrs": ("adr_refs", "ADR-004"),
        "p-life": ("lifecycle_scope", "runtime"),
        "p-gate": ("verification_gate", "pytest tests/test_enforcement_drivers.py"),
    }
    iface_prop_entries = []
    for pid, (pname, pval) in iface_props_map.items():
        if pname == omit_iface_prop:
            continue
        iface_prop_entries.append(
            f'        <property propertyDefinitionRef="{pid}"><value>{pval}</value></property>'
        )
    iface_props_xml = "\n".join(iface_prop_entries)

    node2_x = 120 if overlap_nodes else 320
    extra_ns = ' xmlns:custom="http://proprietary.vendor.example/ext"' if proprietary_ns else ""
    extra_el = "<custom:extension/>" if proprietary_ns else ""
    conn_src = "n-2" if mismatch_connection_endpoints else "n-1"
    conn_tgt = "n-1" if mismatch_connection_endpoints else "n-2"

    return f"""<?xml version="1.0" encoding="UTF-8"?>
<model xmlns="http://www.opengroup.org/xsd/archimate/3.0/"
       xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"{extra_ns}
       identifier="model-test-1">
  <name>Enterprise Distributed Firewall Reference Model</name>
  <elements>
    <element identifier="el-router" xsi:type="ApplicationComponent">
      <name>Two-Tier Topology Router</name>
      <properties>
{props_xml}
      </properties>
    </element>
    <element identifier="el-iface" xsi:type="ApplicationInterface">
      <name>IEnforcementDriver Contract</name>
      <properties>
{iface_props_xml}
      </properties>
    </element>
    <element identifier="el-topo" xsi:type="DataObject">
      <name>Routing Topology Graph</name>
      <properties>
        <property propertyDefinitionRef="p-repo"><value>poc/aerleon_multivendor/data/routing_topology.json</value></property>
        <property propertyDefinitionRef="p-owner"><value>Network Platform</value></property>
        <property propertyDefinitionRef="p-adrs"><value>ADR-001</value></property>
        <property propertyDefinitionRef="p-life"><value>build-time</value></property>
        <property propertyDefinitionRef="p-gate"><value>pytest tests/test_contracts.py</value></property>
      </properties>
    </element>
  </elements>
  <relationships>
    <relationship identifier="rel-1" xsi:type="Access" source="el-router" target="el-topo"/>
    <relationship identifier="rel-2" xsi:type="Serving" source="el-iface" target="el-router"/>
  </relationships>
  <propertyDefinitions>
    <propertyDefinition identifier="p-repo" type="string"><name>repo_path</name></propertyDefinition>
    <propertyDefinition identifier="p-owner" type="string"><name>owner_role</name></propertyDefinition>
    <propertyDefinition identifier="p-adrs" type="string"><name>adr_refs</name></propertyDefinition>
    <propertyDefinition identifier="p-life" type="string"><name>lifecycle_scope</name></propertyDefinition>
    <propertyDefinition identifier="p-gate" type="string"><name>verification_gate</name></propertyDefinition>
  </propertyDefinitions>
  <views>
    <diagrams>
      <view identifier="view-1" xsi:type="Diagram">
        <name>Application Cooperation View</name>
        <node identifier="n-1" elementRef="el-router" x="20" y="20" w="200" h="80"/>
        <node identifier="n-2" elementRef="el-topo" x="{node2_x}" y="20" w="200" h="80"/>
        <node identifier="n-3" elementRef="el-iface" x="620" y="20" w="200" h="80"/>
        <connection identifier="c-1" relationshipRef="rel-1" source="{conn_src}" target="{conn_tgt}"/>
        <connection identifier="c-2" relationshipRef="rel-2" source="n-3" target="n-1"/>
      </view>
    </diagrams>
  </views>
  {extra_el}
</model>
"""


def _build_valid_tier_l_repo(root: Path) -> Path:
    """Create a complete, valid synthetic Tier L repository fixture in tmp_path."""
    arch = root / "docs" / "architecture"
    adr_dir = arch / "adr"
    diag_dir = arch / "diagrams" / "c4"
    archi_dir = arch / "archimate"
    adr_dir.mkdir(parents=True)
    diag_dir.mkdir(parents=True)
    archi_dir.mkdir(parents=True)

    # 7 valid MADR 4.0 ADRs + README index
    readme_lines = ["# ADR Index", ""]
    for idx in range(1, 8):
        adr_id = f"ADR-{idx:03d}"
        fname = f"{adr_id}-decision-{idx}.md"
        (adr_dir / fname).write_text(_valid_adr_content(adr_id, f"Decision {idx}"), encoding="utf-8")
        readme_lines.append(f"- [{adr_id}]({fname})")
    (adr_dir / "README.md").write_text("\n".join(readme_lines) + "\n", encoding="utf-8")

    # Overview markdown with valid relative link
    (arch / "README.md").write_text(
        "# Architecture Overview\n\nSee [ADR Index](adr/README.md) for all decisions.\n",
        encoding="utf-8",
    )

    # Pure-vector .puml <-> .svg pair
    (diag_dir / "c4_context.puml").write_text("@startuml\nA -> B\n@enduml\n", encoding="utf-8")
    (diag_dir / "c4_context.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="100" height="50"><rect width="100" height="50"/></svg>\n',
        encoding="utf-8",
    )

    # 12 OpenSpec specs
    for i in range(1, 13):
        spec_dir = root / "openspec" / "specs" / f"cap-{i:02d}"
        spec_dir.mkdir(parents=True)
        (spec_dir / "spec.md").write_text(f"# Capability {i}\n", encoding="utf-8")

    # 7 JSON schemas (copy real schemas from live repo; ensure nat_policies.schema.json exists in fixture)
    schemas_dir = root / "specs" / "schemas"
    schemas_dir.mkdir(parents=True)
    for schema_file in (REPO_ROOT / "specs" / "schemas").glob("*.json"):
        (schemas_dir / schema_file.name).write_text(schema_file.read_text(encoding="utf-8"), encoding="utf-8")
    nat_schema = schemas_dir / "nat_policies.schema.json"
    if not nat_schema.is_file():
        nat_schema.write_text(
            json.dumps(
                {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "title": "Platform-Agnostic NAT Policies",
                    "type": "object",
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    # PoC structure: 6 exporter modules, 3 drivers, topology with 8 vendors, 5 OPA guardrails
    poc_src = root / "poc" / "aerleon_multivendor" / "src"
    drivers_dir = poc_src / "drivers"
    poc_data = root / "poc" / "aerleon_multivendor" / "data"
    poc_pol = root / "poc" / "aerleon_multivendor" / "policies"
    poc_out = root / "poc" / "aerleon_multivendor" / "output"
    for d in (drivers_dir, poc_data, poc_pol, poc_out):
        d.mkdir(parents=True)

    (poc_src / "topology_router.py").write_text("# stub router\n", encoding="utf-8")
    for mod in VENDOR_EXPORTER_MODULES:
        (poc_src / mod).write_text("# stub exporter\n", encoding="utf-8")

    for drv_file, cls_name, drv_id in (
        ("illumio.py", "IllumioDriver", "illumio-core"),
        ("nsxt.py", "NsxtDfwDriver", "nsxt-dfw"),
        ("aerleon.py", "AerleonPerimeterDriver", "aerleon-perimeter"),
    ):
        (drivers_dir / drv_file).write_text(
            f"class {cls_name}(IEnforcementDriver):\n"
            f"    @property\n"
            f"    def name(self):\n"
            f"        return '{drv_id}'\n",
            encoding="utf-8",
        )

    # Copy real routing_topology.json, enforcement_routing_plan.json & guardrails.rego
    for rel in (
        "data/routing_topology.json",
        "output/enforcement_routing_plan.json",
        "policies/guardrails.rego",
    ):
        src = REPO_ROOT / "poc" / "aerleon_multivendor" / rel
        dst = root / "poc" / "aerleon_multivendor" / rel
        dst.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    # Valid ArchiMate 3.2 XML
    (archi_dir / "enterprise_model.xml").write_text(_valid_archimate_xml(), encoding="utf-8")

    return root


# ---------------------------------------------------------------------------
# Baseline Valid Fixture Check
# ---------------------------------------------------------------------------
def test_valid_synthetic_tier_l_repo_passes_cleanly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    errors = verify_architecture_drift(repo)
    assert errors == []


# ---------------------------------------------------------------------------
# Negative-Mutation Unit Tests (Must Fail Loudly!)
# ---------------------------------------------------------------------------
def test_mutation_removing_recheck_triggers_from_adr_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    adr1 = repo / "docs" / "architecture" / "adr" / "ADR-001-decision-1.md"
    txt = adr1.read_text(encoding="utf-8").split("## Re-Check / Invalidation Triggers")[0]
    adr1.write_text(txt, encoding="utf-8")

    errors = verify_architecture_drift(repo)
    assert any("Re-Check / Invalidation Triggers" in e for e in errors)


def test_mutation_unregistered_adr_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    adr8 = repo / "docs" / "architecture" / "adr" / "ADR-008-unregistered.md"
    adr8.write_text(_valid_adr_content("ADR-008", "Unregistered Decision"), encoding="utf-8")

    errors = verify_architecture_drift(repo)
    assert any("Unregistered ADR 'ADR-008-unregistered.md'" in e for e in errors)


def test_mutation_injecting_unicode_u2194_arrow_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    readme = repo / "docs" / "architecture" / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8") + "\nFlow: A \u2194 B\n", encoding="utf-8")

    errors = verify_architecture_drift(repo)
    assert any("U+2194" in e for e in errors)


def test_mutation_injecting_foreignobject_or_missing_svg_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    svg = repo / "docs" / "architecture" / "diagrams" / "c4" / "c4_context.svg"
    svg.write_text(
        '<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div>bad</div></foreignObject></svg>',
        encoding="utf-8",
    )
    errors = verify_architecture_drift(repo)
    assert any("<foreignObject>" in e for e in errors)

    # Removing the SVG altogether breaks .puml <-> .svg 1:1 parity
    svg.unlink()
    parity_errors = verify_architecture_drift(repo)
    assert any("Missing rendered SVG" in e for e in parity_errors)


@pytest.mark.parametrize("rfc1918_ip", ["192.168.1.10", "10.10.1.5", "172.16.0.1"])
def test_mutation_injecting_rfc1918_lab_ip_fails_loudly(tmp_path: Path, rfc1918_ip: str) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    readme = repo / "docs" / "architecture" / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8") + f"\nLab gateway: {rfc1918_ip}\n", encoding="utf-8")

    errors = verify_architecture_drift(repo)
    assert any(rfc1918_ip in e for e in errors)


def test_mutation_svg_u2194_and_privacy_leak_fail_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    svg = repo / "docs" / "architecture" / "diagrams" / "c4" / "c4_context.svg"
    svg.write_text(
        '<svg xmlns="http://www.w3.org/2000/svg"><text>A \u2194 B ' + '/' + 'Users/devuser/repo</text></svg>',
        encoding="utf-8",
    )
    errors = verify_architecture_drift(repo)
    assert any("U+2194" in e for e in errors)
    assert any("leak" in e.lower() for e in errors)


@pytest.mark.parametrize(
    "leak_token",
    [
        "/" + "Users/exampledev/workspace/repo",
        "file:" + "///tmp/local_notes.md",
        "-----BEGIN " + "PRIVATE KEY-----",
        "AKIA" + "IOSFODNN7EXAMPLE",
    ],
)
def test_mutation_injecting_privacy_leak_strings_fails_loudly(tmp_path: Path, leak_token: str) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    readme = repo / "docs" / "architecture" / "README.md"
    readme.write_text(
        readme.read_text(encoding="utf-8") + f"\nDebug note referencing {leak_token} value.\n",
        encoding="utf-8",
    )
    errors = verify_architecture_drift(repo)
    assert any("leak" in e.lower() for e in errors), f"Expected failure for {leak_token}"


def test_mutation_external_private_leak_patterns_file_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    private_dir = repo / ".arjan"
    private_dir.mkdir(parents=True, exist_ok=True)
    (private_dir / "private_leak_patterns.json").write_text(
        json.dumps(
            {
                "patterns": [
                    {
                        "pattern": "ACME_INTERNAL_CODENAME",
                        "ignore_case": True,
                        "description": "Private org codename leak",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    readme = repo / "docs" / "architecture" / "README.md"
    readme.write_text(
        readme.read_text(encoding="utf-8") + "\nReference to ACME_INTERNAL_CODENAME portal.\n",
        encoding="utf-8",
    )
    errors = verify_architecture_drift(repo)
    assert any("Private org codename leak" in e for e in errors)


def test_mutation_broken_relative_markdown_link_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    readme = repo / "docs" / "architecture" / "README.md"
    readme.write_text(
        readme.read_text(encoding="utf-8") + "\nSee [Missing Doc](adr/ADR-999-missing.md).\n",
        encoding="utf-8",
    )
    errors = verify_architecture_drift(repo)
    assert any("Broken relative Markdown link" in e for e in errors)


def test_mutation_broken_archimate_repo_path_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    xml_file = repo / "docs" / "architecture" / "archimate" / "enterprise_model.xml"
    xml_file.write_text(_valid_archimate_xml(repo_path="poc/nonexistent_module.py"), encoding="utf-8")

    errors = verify_architecture_drift(repo)
    assert any("does not exist" in e and "poc/nonexistent_module.py" in e for e in errors)


def test_mutation_archimate_missing_adr_999_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    xml_file = repo / "docs" / "architecture" / "archimate" / "enterprise_model.xml"
    xml_file.write_text(_valid_archimate_xml(adr_refs="ADR-001, ADR-999"), encoding="utf-8")

    errors = verify_architecture_drift(repo)
    assert any("ADR-999" in e for e in errors)


@pytest.mark.parametrize("missing_prop", MANDATORY_MAINTENANCE_PROPERTIES)
def test_mutation_archimate_missing_mandatory_property_fails_loudly(tmp_path: Path, missing_prop: str) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    xml_file = repo / "docs" / "architecture" / "archimate" / "enterprise_model.xml"
    xml_file.write_text(_valid_archimate_xml(omit_prop=missing_prop), encoding="utf-8")

    errors = verify_architecture_drift(repo)
    assert any(missing_prop in e and "missing mandatory maintenance property" in e for e in errors)


def test_mutation_archimate_overlapping_sibling_nodes_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    xml_file = repo / "docs" / "architecture" / "archimate" / "enterprise_model.xml"
    xml_file.write_text(_valid_archimate_xml(overlap_nodes=True), encoding="utf-8")

    errors = verify_architecture_drift(repo)
    assert any("overlapping sibling nodes" in e for e in errors)


def test_mutation_archimate_proprietary_namespace_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    xml_file = repo / "docs" / "architecture" / "archimate" / "enterprise_model.xml"
    xml_file.write_text(_valid_archimate_xml(proprietary_ns=True), encoding="utf-8")

    errors = verify_architecture_drift(repo)
    assert any("Proprietary XML namespace" in e for e in errors)


def test_mutation_archimate_mismatched_connection_endpoints_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    xml_file = repo / "docs" / "architecture" / "archimate" / "enterprise_model.xml"
    xml_file.write_text(_valid_archimate_xml(mismatch_connection_endpoints=True), encoding="utf-8")

    errors = verify_architecture_drift(repo)
    assert any("does not match relationship" in e for e in errors)


def test_mutation_archimate_application_interface_missing_property_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    xml_file = repo / "docs" / "architecture" / "archimate" / "enterprise_model.xml"
    xml_file.write_text(_valid_archimate_xml(omit_iface_prop="verification_gate"), encoding="utf-8")

    errors = verify_architecture_drift(repo)
    assert any("Core ApplicationInterface" in e and "verification_gate" in e for e in errors)


def test_mutation_missing_enforcement_routing_plan_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    plan_file = repo / "poc" / "aerleon_multivendor" / "output" / "enforcement_routing_plan.json"
    plan_file.unlink()

    errors = verify_architecture_drift(repo)
    assert any("Missing required schema-validated data file" in e and "enforcement_routing_plan.json" in e for e in errors)


def test_export_publications_dry_run_exits_zero() -> None:
    export_script = REPO_ROOT / "scripts" / "export_publications.py"
    if not export_script.is_file():
        pytest.skip("scripts/export_publications.py is not present in the public mirror")
    proc = subprocess.run(
        [sys.executable, str(export_script), "--dry-run"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"export_publications.py --dry-run failed:\n{proc.stdout}\n{proc.stderr}"


def test_export_publications_preserves_git_remote_and_uses_rfc5737(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    export_script = REPO_ROOT / "scripts" / "export_publications.py"
    if not export_script.is_file():
        pytest.skip("scripts/export_publications.py is not present in the public mirror")

    import export_publications as exp  # noqa: E402

    # C-2: verify RFC 5737 TEST-NET-1 replacement instead of live routable 198.51.200.x
    assert exp.sanitize_text("Host 10.60.2.15", True, include_prose_ips=True) == "Host 192.0.2.15"
    # H-5: verify copy_and_sanitize_file defaults to include_prose_ips=False
    sample_src = tmp_path / "src_repo"
    sample_out = tmp_path / "out_repo"
    (sample_src / "scripts").mkdir(parents=True)
    (sample_src / "scripts" / "demo.py").write_text("IP = '10.60.2.15'\n", encoding="utf-8")
    monkeypatch.setattr(exp, "ROOT_DIR", sample_src)
    exp.copy_and_sanitize_file("scripts/demo.py", sample_out, is_public=True)
    assert (sample_out / "scripts" / "demo.py").read_text(encoding="utf-8") == "IP = '10.60.2.15'\n"

    # C-1: verify export_git_repository preserves existing .git history and origin remote
    docs_dir = sample_src / "docs"
    assets_dir = docs_dir / "assets"
    docs_dir.mkdir(parents=True)
    assets_dir.mkdir(parents=True)
    (docs_dir / "doc1.md").write_text("# Doc 1\nInitial content.\n", encoding="utf-8")

    pub_dir = tmp_path / "published"
    monkeypatch.setattr(exp, "DOCS_DIR", docs_dir)
    monkeypatch.setattr(exp, "ASSETS_DIR", assets_dir)
    monkeypatch.setattr(exp, "DIAGRAMS_DIR", docs_dir / "diagrams")
    monkeypatch.setattr(exp, "SCRIPTS_DIR", sample_src / "scripts")
    monkeypatch.setattr(exp, "OUTPUT_DIR", pub_dir)

    cfg = {
        "type": "git-repository",
        "sanitize": True,
        "title": "Test Export",
        "description": "Test",
        "documents": ["doc1.md"],
    }
    exp.export_git_repository("test-repo", cfg)
    repo_dir = pub_dir / "test-repo"
    subprocess.run(
        ["git", "remote", "add", "origin", "https://example.com/org/test-repo.git"],
        cwd=repo_dir,
        check=True,
    )

    # Re-export after updating doc -> must keep origin remote and increment commit count to 2
    (docs_dir / "doc1.md").write_text("# Doc 1\nUpdated content.\n", encoding="utf-8")
    exp.export_git_repository("test-repo", cfg)

    remote_url = subprocess.check_output(
        ["git", "remote", "get-url", "origin"], cwd=repo_dir, text=True
    ).strip()
    commit_count = int(
        subprocess.check_output(["git", "rev-list", "--count", "HEAD"], cwd=repo_dir, text=True).strip()
    )
    assert remote_url == "https://example.com/org/test-repo.git"
    assert commit_count == 2


def test_status_summary_discovers_uncommented_opa_deny_rules_and_dynamic_heading(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    before_count = len(status_gen._discover_opa_guardrails(repo))
    assert before_count >= 6
    rego_file = repo / "poc" / "aerleon_multivendor" / "policies" / "guardrails.rego"
    rego_file.write_text(
        rego_file.read_text(encoding="utf-8")
        + '\ndeny contains msg if {\n    input.port == 3389\n    msg := "RDP_FORBIDDEN: RDP is blocked."\n}\n',
        encoding="utf-8",
    )
    md = status_gen.generate_summary_markdown(repo)
    assert f"| OPA Rego Hard-Deny Guardrails | {before_count + 1} |" in md
    assert "`RDP_FORBIDDEN`" in md
    assert "`docs/architecture/**/*.puml`" in md
    assert "`poc/aerleon_multivendor/src/{aws,azure,checkpoint,cisco,nsxt,paloalto}_exporter.py`" in md
    assert "## 2. Multi-Vendor Policy Exporters (6 Modules / 8 Platforms)" in md


def test_pdf_builder_preflight_and_dynamic_adr_range(tmp_path: Path) -> None:
    import build_architecture_pdf as pdf_builder  # noqa: E402

    chapters = [
        Path("arc42_architecture.md"),
        Path("ADR-001-first.md"),
        Path("ADR-012-twelfth.md"),
    ]
    assert pdf_builder.compute_adr_range(chapters) == "ADR-001 through ADR-012"

    arch = tmp_path / "arch"
    adr_dir = arch / "adr"
    pdf_dir = arch / "pdf"
    adr_dir.mkdir(parents=True)
    pdf_dir.mkdir(parents=True)
    css = pdf_dir / "print.css"
    css.write_text("body { margin: 0; }\n", encoding="utf-8")
    for fname in (
        "arc42_architecture.md",
        "state_transitions_and_threats.md",
        "status_and_capability_summary.md",
    ):
        (arch / fname).write_text(f"# {fname}\n", encoding="utf-8")
    (adr_dir / "README.md").write_text("# ADRs\n", encoding="utf-8")
    (adr_dir / "ADR-001-test.md").write_text("# ADR-001\n", encoding="utf-8")
    (adr_dir / "ADR-009-test.md").write_text("# ADR-009\n", encoding="utf-8")

    assert pdf_builder.main(["--arch-dir", str(arch), "--css", str(css), "--preflight-only"]) == 0

    # Inject U+2194 arrow -> --preflight-only must fail non-zero
    (arch / "arc42_architecture.md").write_text("# Bad A \u2194 B\n", encoding="utf-8")
    assert pdf_builder.main(["--arch-dir", str(arch), "--css", str(css), "--preflight-only"]) == 1


# ---------------------------------------------------------------------------
# Status & Capability Summary Generator Determinism Tests
# ---------------------------------------------------------------------------
def test_status_summary_generator_is_deterministic_and_check_detects_drift(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    out_file = repo / "docs" / "architecture" / "status_and_capability_summary.md"

    first = status_gen.generate_summary_markdown(repo)
    second = status_gen.generate_summary_markdown(repo)
    assert first == second, "Generated summary must be 100% deterministic byte-for-byte"
    assert "\u2194" not in first
    assert "192.168." not in first
    assert "UTC" not in first

    assert status_gen.main(["--repo", str(repo), "--output", str(out_file), "--write"]) == 0
    assert status_gen.main(["--repo", str(repo), "--output", str(out_file), "--check"]) == 0

    # Mutate 1 byte -> --check MUST fail non-zero
    out_file.write_text(out_file.read_text(encoding="utf-8") + " ", encoding="utf-8")
    assert status_gen.main(["--repo", str(repo), "--output", str(out_file), "--check"]) == 1


# ---------------------------------------------------------------------------
# Live Repository Integration Gate (Runs once docs/architecture exists)
# ---------------------------------------------------------------------------
def test_live_repository_architecture_drift_gate() -> None:
    live_arch = REPO_ROOT / "docs" / "architecture"
    if not live_arch.is_dir():
        pytest.skip("docs/architecture/ not yet present (created by Slices 1 & 2)")
    errors = verify_architecture_drift(REPO_ROOT)
    assert errors == [], f"Live repository architecture drift detected:\n" + "\n".join(errors)
