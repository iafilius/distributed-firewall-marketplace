#!/usr/bin/env python3
"""
Deterministic Status & Capability Summary Generator (Tier L)

Inspects live repository artifacts (vendor exporters, enforcement drivers, OPA Rego
guardrails, JSON Schemas, OpenSpec specs, MADR 4.0 ADRs, pure-vector PlantUML/SVG
diagrams, and ArchiMate 3.2 XML models) and produces a 100% deterministic,
timestamp-free Markdown summary.

Modes:
  --write           Write deterministic summary to docs/architecture/status_and_capability_summary.md
  --check           Verify existing summary matches generated output byte-for-byte (CI gate)
  --run-live-gates  Execute live verification gates and write a timestamped report strictly
                    to gitignored dist/docs/live_gate_snapshot.md
"""

from __future__ import annotations

import argparse
import ast
import difflib
import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

ARCHIMATE_NS = "http://www.opengroup.org/xsd/archimate/3.0/"

VENDOR_EXPORTER_MAP: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("aws_exporter.py", ("AWS_SECURITY_GROUP", "AWS_NETWORK_FIREWALL")),
    ("azure_exporter.py", ("AZURE_NSG", "AZURE_FIREWALL")),
    ("checkpoint_exporter.py", ("CHECKPOINT",)),
    ("cisco_exporter.py", ("CISCO_IOS",)),
    ("nsxt_exporter.py", ("VMWARE_NSXT",)),
    ("paloalto_exporter.py", ("PALO_ALTO",)),
)


def _discover_exporters(repo_root: Path) -> Tuple[List[Dict[str, Any]], List[str]]:
    poc_src = repo_root / "poc" / "aerleon_multivendor" / "src"
    topo_path = repo_root / "poc" / "aerleon_multivendor" / "data" / "routing_topology.json"

    topology_vendors: Dict[str, List[str]] = {}
    if topo_path.is_file():
        topo = json.loads(topo_path.read_text(encoding="utf-8"))
        for ep_id, ep_info in sorted(topo.get("enforcement_points", {}).items()):
            vendor = ep_info.get("vendor", "")
            if vendor:
                topology_vendors.setdefault(vendor, []).append(f"{ep_id} ({ep_info.get('tier', 'UNKNOWN')})")

    exporter_rows: List[Dict[str, Any]] = []

    for mod_name, targets in VENDOR_EXPORTER_MAP:
        mod_path = poc_src / mod_name
        present = mod_path.is_file()
        ep_refs: List[str] = []
        for target in targets:
            ep_refs.extend(topology_vendors.get(target, []))
        exporter_rows.append(
            {
                "module": f"poc/aerleon_multivendor/src/{mod_name}",
                "present": present,
                "targets": list(targets),
                "enforcement_points": sorted(ep_refs),
            }
        )

    covered_targets = sorted(topology_vendors.keys())
    return exporter_rows, covered_targets


def _discover_drivers(repo_root: Path) -> List[Dict[str, str]]:
    drivers_dir = repo_root / "poc" / "aerleon_multivendor" / "src" / "drivers"
    drivers: List[Dict[str, str]] = []
    if not drivers_dir.is_dir():
        return drivers

    for py_file in sorted(drivers_dir.glob("*.py")):
        if py_file.name in ("__init__.py", "base.py"):
            continue
        source = py_file.read_text(encoding="utf-8")
        try:
            tree = ast.parse(source, filename=str(py_file))
        except SyntaxError:
            continue

        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            bases = [
                b.id if isinstance(b, ast.Name) else (b.attr if isinstance(b, ast.Attribute) else "")
                for b in node.bases
            ]
            if "IEnforcementDriver" not in bases:
                continue

            driver_id = py_file.stem
            fabrics: List[str] = []
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == "name":
                    for sub in ast.walk(item):
                        if isinstance(sub, ast.Return) and isinstance(sub.value, ast.Constant) and isinstance(sub.value.value, str):
                            driver_id = sub.value.value
                if isinstance(item, ast.FunctionDef) and item.name == "supported_fabrics":
                    for sub in ast.walk(item):
                        if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) and sub.value.id == "FabricType":
                            fabrics.append(sub.attr)

            drivers.append(
                {
                    "driver_id": driver_id,
                    "class_name": node.name,
                    "module": f"poc/aerleon_multivendor/src/drivers/{py_file.name}",
                    "fabrics": ", ".join(sorted(set(fabrics))) if fabrics else "N/A",
                }
            )

    return sorted(drivers, key=lambda d: d["driver_id"])


def _discover_opa_guardrails(repo_root: Path) -> List[Dict[str, str]]:
    rego_path = repo_root / "poc" / "aerleon_multivendor" / "policies" / "guardrails.rego"
    if not rego_path.is_file():
        return []

    text = rego_path.read_text(encoding="utf-8")
    pattern = re.compile(
        r"(?m)(?:^#[ \t]*([^\n]+)\n)?^deny\s+contains\s+\w+\s+if\s*\{(.*?)^\}",
        re.DOTALL,
    )
    guardrails: List[Dict[str, str]] = []
    for idx, match in enumerate(pattern.finditer(text), start=1):
        comment = match.group(1)
        body = match.group(2)
        code_match = re.search(r'"([A-Z][A-Z0-9_]+):', body)
        code = code_match.group(1) if code_match else "UNCLASSIFIED_DENY"
        title = comment.strip() if comment and comment.strip() else f"Deny Rule #{idx}: {code}"
        guardrails.append({"title": title, "code": code})
    return guardrails


def _discover_schemas(repo_root: Path) -> List[Dict[str, str]]:
    schemas_dir = repo_root / "specs" / "schemas"
    if not schemas_dir.is_dir():
        return []
    rows: List[Dict[str, str]] = []
    for sp in sorted(schemas_dir.glob("*.json")):
        try:
            data = json.loads(sp.read_text(encoding="utf-8"))
            title = str(data.get("title", sp.stem))
            draft = str(data.get("$schema", "unknown"))
        except json.JSONDecodeError:
            title = sp.stem
            draft = "invalid-json"
        rows.append(
            {
                "file": f"specs/schemas/{sp.name}",
                "title": title,
                "draft": draft,
            }
        )
    return rows


def _discover_openspec_specs(repo_root: Path) -> List[str]:
    specs_dir = repo_root / "openspec" / "specs"
    if not specs_dir.is_dir():
        return []
    return sorted(p.parent.name for p in specs_dir.glob("*/spec.md"))


def _discover_adrs(repo_root: Path) -> List[Dict[str, str]]:
    adr_dir = repo_root / "docs" / "architecture" / "adr"
    if not adr_dir.is_dir():
        return []
    adrs: List[Dict[str, str]] = []
    for adr_file in sorted(adr_dir.glob("ADR-*.md")):
        content = adr_file.read_text(encoding="utf-8")
        m_title = re.search(r"(?m)^#\s+(.+)$", content)
        title = m_title.group(1).strip() if m_title else adr_file.stem
        m_status = re.search(
            r"(?im)^\s*(?:\*\*Status:\*\*|-\s*Status:|status\s*:|\|\s*\*?\*?Status\*?\*?\s*\|)\s*([^|\n]+)",
            content,
        )
        status = m_status.group(1).strip().strip("*") if m_status else "Unspecified"
        m_id = re.match(r"^(ADR-\d{3})", adr_file.name)
        adr_id = m_id.group(1) if m_id else adr_file.stem
        adrs.append(
            {
                "id": adr_id,
                "file": f"docs/architecture/adr/{adr_file.name}",
                "title": title,
                "status": status,
            }
        )
    return adrs


def _discover_diagrams(repo_root: Path) -> List[Dict[str, str]]:
    arch_dir = repo_root / "docs" / "architecture"
    if not arch_dir.is_dir():
        return []
    rows: List[Dict[str, str]] = []
    for puml in sorted(arch_dir.rglob("*.puml")):
        rel_puml = puml.relative_to(repo_root).as_posix()
        svg = puml.with_suffix(".svg")
        svg_status = "Present (pure-vector)" if svg.is_file() else "Missing"
        if svg.is_file() and "<foreignobject" in svg.read_text(encoding="utf-8", errors="ignore").lower():
            svg_status = "INVALID (<foreignObject>)"
        rows.append({"puml": rel_puml, "svg_status": svg_status})
    return rows


def _discover_archimate_models(repo_root: Path) -> List[Dict[str, Any]]:
    archi_dir = repo_root / "docs" / "architecture" / "archimate"
    if not archi_dir.is_dir():
        return []
    models: List[Dict[str, Any]] = []
    ns = {"a": ARCHIMATE_NS}
    for xml_file in sorted(archi_dir.glob("*.xml")):
        rel = xml_file.relative_to(repo_root).as_posix()
        try:
            root = ET.parse(xml_file).getroot()
            el_count = len(root.findall("./a:elements/a:element", ns))
            rel_count = len(root.findall("./a:relationships/a:relationship", ns))
            view_count = len(root.findall("./a:views/a:diagrams/a:view", ns))
        except ET.ParseError:
            el_count, rel_count, view_count = 0, 0, 0
        models.append(
            {
                "file": rel,
                "elements": el_count,
                "relationships": rel_count,
                "views": view_count,
            }
        )
    return models


def generate_summary_markdown(repo_root: Path) -> str:
    """Build 100% deterministic, timestamp-free Markdown summary of live repo capabilities."""
    repo_root = repo_root.resolve()
    exporter_rows, covered_targets = _discover_exporters(repo_root)
    drivers = _discover_drivers(repo_root)
    guardrails = _discover_opa_guardrails(repo_root)
    schemas = _discover_schemas(repo_root)
    openspec_specs = _discover_openspec_specs(repo_root)
    adrs = _discover_adrs(repo_root)
    diagrams = _discover_diagrams(repo_root)
    archimate_models = _discover_archimate_models(repo_root)

    present_exporter_count = sum(1 for r in exporter_rows if r["present"])

    lines: List[str] = [
        "# Architecture Status & Capability Summary",
        "",
        "> **Deterministic Artifact:** Generated automatically from live repository code, schemas, specs, and architecture artifacts by `scripts/generate_status_summary.py --write`.",
        "> Verified in CI via `scripts/generate_status_summary.py --check`. Zero timestamps or dirty git SHAs are committed here; live gate execution timings belong exclusively in gitignored `dist/docs/live_gate_snapshot.md`.",
        "",
        "## 1. Live Capability Inventory Snapshot",
        "",
        "| Architecture Layer / Dimension | Live Count | Source Location |",
        "| :--- | :---: | :--- |",
        f"| MADR 4.0 Architecture Decision Records | {len(adrs)} | `docs/architecture/adr/ADR-*.md` |",
        f"| Pure-Vector PlantUML Diagrams | {len(diagrams)} | `docs/architecture/**/*.puml` |",
        f"| ArchiMate 3.2 Open Exchange XML Models | {len(archimate_models)} | `docs/architecture/archimate/*.xml` |",
        f"| OpenSpec Capability Specifications | {len(openspec_specs)} | `openspec/specs/*/spec.md` |",
        f"| Executable JSON Schemas (Draft 2020-12) | {len(schemas)} | `specs/schemas/*.json` |",
        f"| OPA Rego Hard-Deny Guardrails | {len(guardrails)} | `poc/aerleon_multivendor/policies/guardrails.rego` |",
        f"| Pluggable Enforcement Drivers (`IEnforcementDriver`) | {len(drivers)} | `poc/aerleon_multivendor/src/drivers/` |",
        f"| Multi-Vendor Exporter Modules | {present_exporter_count} | `poc/aerleon_multivendor/src/{{aws,azure,checkpoint,cisco,nsxt,paloalto}}_exporter.py` |",
        f"| Targeted Enforcement Platforms | {len(covered_targets)} | `poc/aerleon_multivendor/data/routing_topology.json` |",
        "",
        f"## 2. Multi-Vendor Policy Exporters ({present_exporter_count} Modules / {len(covered_targets)} Platforms)",
        "",
        "| Exporter Module | Target Platforms | Topology Enforcement Points | Status |",
        "| :--- | :--- | :--- | :---: |",
    ]

    for row in exporter_rows:
        targets_str = ", ".join(f"`{t}`" for t in row["targets"])
        eps_str = ", ".join(f"`{ep}`" for ep in row["enforcement_points"]) if row["enforcement_points"] else "None"
        status = "Implemented" if row["present"] else "Missing"
        lines.append(f"| `{row['module']}` | {targets_str} | {eps_str} | {status} |")

    lines.extend(
        [
            "",
            "## 3. Pluggable Enforcement Drivers (`IEnforcementDriver`)",
            "",
            "| Driver ID | Class | Supported Fabrics | Implementation |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )

    for drv in drivers:
        lines.append(
            f"| `{drv['driver_id']}` | `{drv['class_name']}` | `{drv['fabrics']}` | `{drv['module']}` |"
        )

    lines.extend(
        [
            "",
            "## 4. OPA Rego Governance Guardrails",
            "",
            "| Guardrail Rule | Violation Code | Source |",
            "| :--- | :--- | :--- |",
        ]
    )

    for gr in guardrails:
        lines.append(
            f"| {gr['title']} | `{gr['code']}` | `poc/aerleon_multivendor/policies/guardrails.rego` |"
        )

    lines.extend(
        [
            "",
            "## 5. Executable Contract Schemas (JSON Schema Draft 2020-12)",
            "",
            "| Schema File | Contract Title |",
            "| :--- | :--- |",
        ]
    )

    for sc in schemas:
        lines.append(f"| `{sc['file']}` | {sc['title']} |")

    lines.extend(
        [
            "",
            "## 6. OpenSpec Capability Specifications",
            "",
        ]
    )
    if openspec_specs:
        for spec_name in openspec_specs:
            lines.append(f"- `{spec_name}` (`openspec/specs/{spec_name}/spec.md`)")
    else:
        lines.append("- None discovered under `openspec/specs/*/spec.md`.")

    lines.extend(
        [
            "",
            "## 7. Architecture Decision Records (MADR 4.0)",
            "",
            "| ADR ID | Title | Status | File |",
            "| :--- | :--- | :---: | :--- |",
        ]
    )
    if adrs:
        for adr in adrs:
            lines.append(f"| `{adr['id']}` | {adr['title']} | {adr['status']} | `{adr['file']}` |")
    else:
        lines.append("| — | No ADRs discovered yet | — | `docs/architecture/adr/` |")

    lines.extend(
        [
            "",
            "## 8. Pure-Vector Diagrams & ArchiMate 3.2 Models",
            "",
            "### PlantUML / SVG Diagrams",
            "",
            "| Source `.puml` | SVG Rendering Status |",
            "| :--- | :--- |",
        ]
    )
    if diagrams:
        for d in diagrams:
            lines.append(f"| `{d['puml']}` | {d['svg_status']} |")
    else:
        lines.append("| — | No `.puml` diagrams discovered yet |")

    lines.extend(
        [
            "",
            "### ArchiMate 3.2 Open Exchange XML Models",
            "",
            "| Model File | Elements | Relationships | Views |",
            "| :--- | :---: | :---: | :---: |",
        ]
    )
    if archimate_models:
        for m in archimate_models:
            lines.append(f"| `{m['file']}` | {m['elements']} | {m['relationships']} | {m['views']} |")
    else:
        lines.append("| — | 0 | 0 | 0 |")

    lines.append("")
    return "\n".join(lines)


def run_live_gates(repo_root: Path, snapshot_path: Path) -> int:
    """Execute live verification commands and write a timestamped report strictly to dist/docs/."""
    repo_root = repo_root.resolve()
    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    uv_bin = shutil.which("uv")
    pytest_cmd = (
        [uv_bin, "run", "--with", "pytest", "--with", "pyyaml", "--with", "jsonschema", "pytest", "tests", "-v", "-W", "error"]
        if uv_bin
        else [sys.executable, "-m", "pytest", "tests", "-v", "-W", "error"]
    )

    gates: List[Tuple[str, List[str]]] = [
        ("OPA Rego Guardrail Tests", ["opa", "test", "poc/aerleon_multivendor/policies", "policies", "-v"]),
        ("Architecture Drift & Hygiene Gate", [sys.executable, "scripts/verify_architecture_drift.py", "--repo", str(repo_root)]),
        ("Status Summary Determinism Check", [sys.executable, "scripts/generate_status_summary.py", "--repo", str(repo_root), "--check"]),
        ("Executable Contract, PoC, Driver & Fitness Suite", pytest_cmd),
        ("PoC Multi-Vendor Compilation & Routing Demo", [sys.executable, "poc/aerleon_multivendor/run_demo.py"]),
        ("PoC Pluggable Enforcement Drivers Demo", [sys.executable, "poc/aerleon_multivendor/run_drivers_demo.py"]),
        ("PoC OPA WebAssembly Guardrails Demo", [sys.executable, "poc/aerleon_multivendor/run_opa_demo.py"]),
    ]

    overall_rc = 0
    report_lines: List[str] = [
        "# Live Verification Gate Execution Snapshot",
        "",
        f"- **Executed (UTC):** `{generated_at}`",
        "- **Artifact Policy:** Ephemeral execution snapshot stored strictly under gitignored `dist/docs/`.",
        "",
        "| Gate | Status | Exit Code |",
        "| :--- | :---: | :---: |",
    ]
    details: List[str] = []

    for label, cmd in gates:
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                timeout=120,
            )
            rc = proc.returncode
            out = (proc.stdout + "\n" + proc.stderr).strip()
        except FileNotFoundError as exc:
            rc = 127
            out = f"Command not found: {exc}"
        except subprocess.TimeoutExpired:
            rc = 124
            out = "Command timed out after 120s"

        if rc != 0:
            overall_rc = 1
        status = "PASS" if rc == 0 else "FAIL"
        report_lines.append(f"| {label} | {status} | `{rc}` |")
        details.extend(
            [
                "",
                f"## {label}",
                "",
                "```text",
                out if out else "(no output)",
                "```",
            ]
        )

    report_lines.extend(details)
    report_lines.append("")
    snapshot_path.write_text("\n".join(report_lines), encoding="utf-8")
    print(f"Wrote live gate snapshot to {snapshot_path} (overall exit={overall_rc})")
    return overall_rc


def main(argv: Optional[Sequence[str]] = None) -> int:
    default_repo = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Generate or verify deterministic docs/architecture/status_and_capability_summary.md."
    )
    parser.add_argument("--repo", type=Path, default=default_repo, help="Repository root path.")
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Target summary Markdown path (default: <repo>/docs/architecture/status_and_capability_summary.md).",
    )
    parser.add_argument(
        "--snapshot-output",
        type=Path,
        default=None,
        help="Target live gate snapshot path (default: <repo>/dist/docs/live_gate_snapshot.md).",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="Write deterministic summary file.")
    mode.add_argument("--check", action="store_true", help="Fail if committed summary differs byte-for-byte.")
    mode.add_argument(
        "--run-live-gates",
        action="store_true",
        help="Run live verification checks and write timestamped report to dist/docs/live_gate_snapshot.md.",
    )
    args = parser.parse_args(argv)

    repo_root = args.repo.resolve()
    target_path = (
        args.output
        if args.output is not None
        else repo_root / "docs" / "architecture" / "status_and_capability_summary.md"
    )
    snapshot_path = (
        args.snapshot_output
        if args.snapshot_output is not None
        else repo_root / "dist" / "docs" / "live_gate_snapshot.md"
    )

    if args.run_live_gates:
        return run_live_gates(repo_root, snapshot_path)

    generated = generate_summary_markdown(repo_root)

    if args.write:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(generated, encoding="utf-8")
        print(f"Wrote deterministic status summary to {target_path}")
        return 0

    if args.check:
        if not target_path.is_file():
            print(f"DRIFT: Target summary file does not exist: {target_path}", file=sys.stderr)
            return 1
        existing = target_path.read_text(encoding="utf-8")
        if existing != generated:
            diff = "".join(
                difflib.unified_diff(
                    existing.splitlines(keepends=True),
                    generated.splitlines(keepends=True),
                    fromfile=str(target_path),
                    tofile="generated (live repo)",
                )
            )
            print("DRIFT: Status & capability summary is out of date. Run --write to update.", file=sys.stderr)
            print(diff, file=sys.stderr)
            return 1
        print(f"OK: {target_path} matches live repository state byte-for-byte.")
        return 0

    sys.stdout.write(generated)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
