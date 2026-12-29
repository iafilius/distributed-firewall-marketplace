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
    overlap_nodes: bool = False,
    proprietary_ns: bool = False,
) -> str:
    props_map: Dict[str, str] = {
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

    node2_x = 120 if overlap_nodes else 320
    extra_ns = ' xmlns:custom="http://proprietary.vendor.example/ext"' if proprietary_ns else ""
    extra_el = "<custom:extension/>" if proprietary_ns else ""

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
        <connection identifier="c-1" relationshipRef="rel-1" source="n-1" target="n-2"/>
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

    # 11 OpenSpec specs
    for i in range(1, 12):
        spec_dir = root / "openspec" / "specs" / f"cap-{i:02d}"
        spec_dir.mkdir(parents=True)
        (spec_dir / "spec.md").write_text(f"# Capability {i}\n", encoding="utf-8")

    # 6 JSON schemas (copy real schemas from live repo)
    schemas_dir = root / "specs" / "schemas"
    schemas_dir.mkdir(parents=True)
    for schema_file in (REPO_ROOT / "specs" / "schemas").glob("*.json"):
        (schemas_dir / schema_file.name).write_text(schema_file.read_text(encoding="utf-8"), encoding="utf-8")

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


def test_mutation_injecting_rfc1918_lab_ip_fails_loudly(tmp_path: Path) -> None:
    repo = _build_valid_tier_l_repo(tmp_path)
    readme = repo / "docs" / "architecture" / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8") + "\nLab gateway: 192.168.1.10\n", encoding="utf-8")

    errors = verify_architecture_drift(repo)
    assert any("192.168.1.10" in e for e in errors)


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
