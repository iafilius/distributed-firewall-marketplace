#!/usr/bin/env python3
"""
Repository-Local Architecture Drift & Hygiene Fitness Gate (Tier L)

Pure Python stdlib validator enforcing all Layer 1-5 Architecture-as-Code invariants:
  a) MADR 4.0 required headings + Re-Check / Invalidation Triggers + adr/README.md index
  b) Pure-vector .puml <-> .svg 1:1 parity & zero <foreignObject> tags in SVGs
  c) Zero U+2194 arrows, zero 192.168.x.x private lab IPs, zero broken relative Markdown
     links, and zero corporate/internal privacy leaks across docs/architecture/
  d) Open Group ArchiMate 3.2 XML validation: namespace purity, referential integrity,
     non-overlapping sibling node boxes, all 5 mandatory maintenance properties on core
     elements, semantic repo_path verification on disk, and semantic ADR-NNN resolution
  e) Live-count parity checks against actual repository code, schemas, specs & OPA rules
  f) Strict JSON Schema Draft 2020-12 contract validation using a dedicated _MISSING
     sentinel (never conflating missing keys with JSON null)
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

# Dedicated sentinel so missing JSON keys are NEVER conflated with JSON null (None).
_MISSING = object()

ARCHIMATE_NS = "http://www.opengroup.org/xsd/archimate/3.0/"
XSI_NS = "http://www.w3.org/2001/XMLSchema-instance"
XML_NS = "http://www.w3.org/XML/1998/namespace"
ALLOWED_XML_NS = {ARCHIMATE_NS, XSI_NS, XML_NS}

CORE_ARCHIMATE_ELEMENT_TYPES: Set[str] = {
    "ApplicationComponent",
    "ApplicationInterface",
    "DataObject",
    "Node",
    "SystemSoftware",
    "WorkPackage",
}

MANDATORY_MAINTENANCE_PROPERTIES: Tuple[str, ...] = (
    "repo_path",
    "owner_role",
    "adr_refs",
    "lifecycle_scope",
    "verification_gate",
)

REQUIRED_MADR_PATTERNS: Sequence[Tuple[str, str]] = (
    ("Status metadata", r"(?im)^\s*(?:\*\*Status:\*\*|\|\s*\*?\*?Status\*?\*?\s*\||-\s*Status:|status\s*:)"),
    ("Context and Problem Statement", r"(?im)^##\s+Context and Problem Statement\b"),
    ("Decision Drivers", r"(?im)^##\s+Decision Drivers\b"),
    ("Considered Options", r"(?im)^##\s+Considered Options\b"),
    ("Decision Outcome", r"(?im)^##\s+Decision Outcome\b"),
    ("Consequences", r"(?im)^##+\s+(?:Consequences|Positive Consequences)\b"),
    ("Re-Check / Invalidation Triggers", r"(?im)^##\s+Re-Check\s*/\s*Invalidation Triggers\b"),
)

# Generic public-safe privacy & OSINT hygiene patterns (zero employer identifiers hardcoded).
# Private monorepo workspaces can optionally supply organization-specific rules in
# `.arjan/private_leak_patterns.json` (git-excluded from public mirrors), which are
# automatically loaded at runtime when present.
PRIVACY_LEAK_PATTERNS: Sequence[Tuple[str, int, str]] = (
    (r"/Users/[A-Za-z0-9_.-]+", 0, "Local macOS workstation path leak"),
    (r"/home/(?!admin\b|user\b|runner\b)[A-Za-z0-9_.-]+", 0, "Local Linux workstation path leak"),
    (r"[A-Za-z]:\\+Users\\+", 0, "Local Windows workstation path leak"),
    (r"file:///", re.IGNORECASE, "Local file:/// URI leak"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", 0, "Private cryptographic key leak"),
    (r"ghp_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}", 0, "API/cloud token leak"),
)


def load_effective_leak_patterns(
    repo_root: Path,
    extra_patterns: Optional[Sequence[Tuple[str, int, str]]] = None,
) -> List[Tuple[str, int, str]]:
    """Combine built-in public-safe privacy patterns with optional local private patterns."""
    patterns: List[Tuple[str, int, str]] = list(PRIVACY_LEAK_PATTERNS)
    local_rules_file = repo_root / ".arjan" / "private_leak_patterns.json"
    if local_rules_file.is_file():
        payload = json.loads(local_rules_file.read_text(encoding="utf-8"))
        for entry in payload.get("patterns", []):
            pat = entry.get("pattern", "")
            if not pat:
                continue
            flags = re.IGNORECASE if entry.get("ignore_case", False) else 0
            desc = entry.get("description", "Private organization leak pattern")
            patterns.append((pat, flags, desc))
    if extra_patterns:
        patterns.extend(extra_patterns)
    return patterns

VENDOR_EXPORTER_MODULES: Tuple[str, ...] = (
    "aws_exporter.py",
    "azure_exporter.py",
    "checkpoint_exporter.py",
    "cisco_exporter.py",
    "nsxt_exporter.py",
    "paloalto_exporter.py",
)

EXPECTED_BASELINES: Dict[str, int] = {
    "min_adrs": 7,
    "min_openspec_specs": 11,
    "min_schemas": 7,
    "exact_drivers": 3,
    "exact_vendor_exporter_modules": 6,
    "exact_vendor_platforms": 8,
    "min_opa_deny_guardrails": 6,
    "min_archimate_models": 1,
}


# ---------------------------------------------------------------------------
# Stdlib JSON Schema Draft 2020-12 Validator (_MISSING sentinel aware)
# ---------------------------------------------------------------------------
def _matches_json_type(value: Any, expected_type: str) -> bool:
    if expected_type == "null":
        return value is None
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return True


def validate_json_schema(instance: Any, schema: Dict[str, Any], path: str = "$") -> List[str]:
    """
    Pure-stdlib JSON Schema Draft 2020-12 structural validator.
    Strictly distinguishes missing object keys (_MISSING) from explicit JSON null (None).
    """
    errors: List[str] = []

    if instance is _MISSING:
        return [f"{path}: Missing required value"]

    expected_type = schema.get("type", _MISSING)
    if expected_type is not _MISSING:
        allowed_types = [expected_type] if isinstance(expected_type, str) else list(expected_type)
        if not any(_matches_json_type(instance, t) for t in allowed_types):
            actual = "null" if instance is None else type(instance).__name__
            errors.append(f"{path}: Expected type {allowed_types}, got {actual} ({instance!r})")
            return errors

    enum_values = schema.get("enum", _MISSING)
    if enum_values is not _MISSING:
        if not any(instance == v and type(instance) is type(v) for v in enum_values):
            errors.append(f"{path}: Value {instance!r} is not in enum {enum_values}")

    one_of = schema.get("oneOf", _MISSING)
    if one_of is not _MISSING:
        matches = sum(1 for sub in one_of if not validate_json_schema(instance, sub, path))
        if matches != 1:
            errors.append(f"{path}: Value {instance!r} matched {matches} of {len(one_of)} oneOf schemas (expected 1)")

    any_of = schema.get("anyOf", _MISSING)
    if any_of is not _MISSING:
        if not any(not validate_json_schema(instance, sub, path) for sub in any_of):
            errors.append(f"{path}: Value {instance!r} did not match anyOf schemas")

    all_of = schema.get("allOf", _MISSING)
    if all_of is not _MISSING:
        for idx, sub in enumerate(all_of):
            errors.extend(validate_json_schema(instance, sub, f"{path}.allOf[{idx}]"))

    if isinstance(instance, str):
        min_len = schema.get("minLength", _MISSING)
        if min_len is not _MISSING and len(instance) < min_len:
            errors.append(f"{path}: String length {len(instance)} < minLength {min_len}")
        max_len = schema.get("maxLength", _MISSING)
        if max_len is not _MISSING and len(instance) > max_len:
            errors.append(f"{path}: String length {len(instance)} > maxLength {max_len}")
        pattern = schema.get("pattern", _MISSING)
        if pattern is not _MISSING and re.search(pattern, instance) is None:
            errors.append(f"{path}: String {instance!r} does not match pattern {pattern!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        minimum = schema.get("minimum", _MISSING)
        if minimum is not _MISSING and instance < minimum:
            errors.append(f"{path}: Value {instance} < minimum {minimum}")
        maximum = schema.get("maximum", _MISSING)
        if maximum is not _MISSING and instance > maximum:
            errors.append(f"{path}: Value {instance} > maximum {maximum}")

    if isinstance(instance, list):
        min_items = schema.get("minItems", _MISSING)
        if min_items is not _MISSING and len(instance) < min_items:
            errors.append(f"{path}: Array length {len(instance)} < minItems {min_items}")
        max_items = schema.get("maxItems", _MISSING)
        if max_items is not _MISSING and len(instance) > max_items:
            errors.append(f"{path}: Array length {len(instance)} > maxItems {max_items}")
        item_schema = schema.get("items", _MISSING)
        if item_schema is not _MISSING and isinstance(item_schema, dict):
            for idx, elem in enumerate(instance):
                errors.extend(validate_json_schema(elem, item_schema, f"{path}[{idx}]"))

    if isinstance(instance, dict):
        min_props = schema.get("minProperties", _MISSING)
        if min_props is not _MISSING and len(instance) < min_props:
            errors.append(f"{path}: Object has {len(instance)} properties < minProperties {min_props}")
        max_props = schema.get("maxProperties", _MISSING)
        if max_props is not _MISSING and len(instance) > max_props:
            errors.append(f"{path}: Object has {len(instance)} properties > maxProperties {max_props}")

        prop_names_schema = schema.get("propertyNames", _MISSING)
        if prop_names_schema is not _MISSING and isinstance(prop_names_schema, dict):
            for key in instance.keys():
                errors.extend(validate_json_schema(key, prop_names_schema, f"{path}.<key:{key}>"))

        required_keys = schema.get("required", _MISSING)
        if required_keys is not _MISSING:
            for req_key in required_keys:
                val = instance.get(req_key, _MISSING)
                if val is _MISSING:
                    errors.append(f"{path}: Missing required property '{req_key}'")

        properties = schema.get("properties", {})
        additional_props = schema.get("additionalProperties", True)

        for key, val in instance.items():
            key_path = f"{path}.{key}"
            if key in properties:
                errors.extend(validate_json_schema(val, properties[key], key_path))
            else:
                if additional_props is False:
                    errors.append(f"{key_path}: Unexpected additional property '{key}'")
                elif isinstance(additional_props, dict):
                    errors.extend(validate_json_schema(val, additional_props, key_path))

    return errors


# ---------------------------------------------------------------------------
# XML / ArchiMate 3.2 Helpers
# ---------------------------------------------------------------------------
def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if tag.startswith("{") and "}" in tag else tag


def _get_ns(tag: str) -> str:
    return tag[1:].split("}", 1)[0] if tag.startswith("{") and "}" in tag else ""


def _boxes_overlap(a: Tuple[int, int, int, int], b: Tuple[int, int, int, int]) -> bool:
    ax, ay, aw, ah = a
    bx, by, bw, bh = b
    return not (ax + aw <= bx or bx + bw <= ax or ay + ah <= by or by + bh <= ay)


def _extract_xsi_type(el: ET.Element) -> str:
    raw = el.attrib.get(f"{{{XSI_NS}}}type", "")
    return raw.split(":", 1)[-1] if ":" in raw else raw


def validate_archimate_xml(
    xml_path: Path,
    *,
    repo_root: Path,
    adr_dir: Path,
) -> List[str]:
    """
    Validate Open Group ArchiMate 3.2 Open Exchange XML:
      - Strict namespace purity (Open Group ArchiMate 3.0 + xsi + xml only)
      - Referential integrity for elements, relationships, and diagram views
      - Non-overlapping sibling (x, y, w, h) view node boxes
      - All 5 mandatory maintenance properties on every core element
      - Semantic resolution of repo_path against disk and adr_refs against ADR-*.md
    """
    errors: List[str] = []
    try:
        root = ET.parse(xml_path).getroot()
    except ET.ParseError as exc:
        return [f"{xml_path}: XML parse error: {exc}"]

    if _get_ns(root.tag) != ARCHIMATE_NS or _strip_ns(root.tag) != "model":
        return [f"{xml_path}: Root element must be {{{ARCHIMATE_NS}}}model"]

    # Namespace purity check
    for elem in root.iter():
        ns_uri = _get_ns(elem.tag)
        if ns_uri and ns_uri not in ALLOWED_XML_NS:
            errors.append(f"{xml_path}: Proprietary XML namespace '{ns_uri}' on <{_strip_ns(elem.tag)}>")
        for attr in elem.attrib:
            ans = _get_ns(attr)
            if ans and ans not in ALLOWED_XML_NS:
                errors.append(f"{xml_path}: Proprietary attribute namespace '{ans}' on <{_strip_ns(elem.tag)}>")

    ns = {"a": ARCHIMATE_NS}
    prop_defs: Dict[str, str] = {
        pd.attrib.get("identifier", ""): (pd.findtext("a:name", default="", namespaces=ns) or "").strip()
        for pd in root.findall("./a:propertyDefinitions/a:propertyDefinition", ns)
    }

    defined_prop_names = set(prop_defs.values())
    for mandatory_prop in MANDATORY_MAINTENANCE_PROPERTIES:
        if mandatory_prop not in defined_prop_names:
            errors.append(f"{xml_path}: Missing mandatory <propertyDefinition> '{mandatory_prop}'")

    existing_adr_ids: Set[str] = set()
    if adr_dir.is_dir():
        for adr_file in adr_dir.glob("ADR-*.md"):
            m_adr = re.match(r"^(ADR-\d{3})\b", adr_file.name)
            if m_adr:
                existing_adr_ids.add(m_adr.group(1))

    el_ids: Set[str] = set()
    for el in root.findall("./a:elements/a:element", ns):
        eid = el.attrib.get("identifier", "")
        if not eid:
            errors.append(f"{xml_path}: <element> missing identifier attribute")
            continue
        if eid in el_ids:
            errors.append(f"{xml_path}: Duplicate element identifier '{eid}'")
        el_ids.add(eid)

        el_type = _extract_xsi_type(el)
        present_props: Dict[str, str] = {}

        for prop in el.findall("./a:properties/a:property", ns):
            pref = prop.attrib.get("propertyDefinitionRef", "")
            if pref not in prop_defs:
                errors.append(f"{xml_path}: Element '{eid}' references unknown propertyDefinitionRef '{pref}'")
                continue
            pname = prop_defs[pref]
            pval = (prop.findtext("a:value", default="", namespaces=ns) or "").strip()
            present_props[pname] = pval

            if pname == "repo_path" and pval:
                for token in [t.strip() for t in re.split(r"[;,]", pval) if t.strip()]:
                    if token.lower() in ("n/a", "external", "none"):
                        continue
                    if "*" in token:
                        if not list(repo_root.glob(token)):
                            errors.append(
                                f"{xml_path}: Element '{eid}' repo_path glob '{token}' matched zero files under {repo_root}"
                            )
                        continue
                    candidate = (repo_root / token).resolve()
                    if not candidate.exists():
                        errors.append(
                            f"{xml_path}: Element '{eid}' repo_path '{token}' does not exist under {repo_root}"
                        )

            if pname == "adr_refs" and pval:
                cited_adrs = re.findall(r"\bADR-\d{3}\b", pval)
                for adr_id in cited_adrs:
                    if adr_id not in existing_adr_ids:
                        errors.append(f"{xml_path}: Element '{eid}' adr_refs cites missing '{adr_id}'")

        if el_type in CORE_ARCHIMATE_ELEMENT_TYPES:
            for mandatory_prop in MANDATORY_MAINTENANCE_PROPERTIES:
                val = present_props.get(mandatory_prop, _MISSING)
                if val is _MISSING or not str(val).strip():
                    errors.append(
                        f"{xml_path}: Core {el_type} element '{eid}' missing mandatory maintenance property '{mandatory_prop}'"
                    )

    rel_ids: Set[str] = set()
    rel_endpoints: Dict[str, Tuple[str, str]] = {}
    for rel in root.findall("./a:relationships/a:relationship", ns):
        rid = rel.attrib.get("identifier", "")
        src = rel.attrib.get("source", "")
        tgt = rel.attrib.get("target", "")
        if not rid:
            errors.append(f"{xml_path}: <relationship> missing identifier attribute")
            continue
        if rid in rel_ids:
            errors.append(f"{xml_path}: Duplicate relationship identifier '{rid}'")
        rel_ids.add(rid)
        rel_endpoints[rid] = (src, tgt)
        if src not in el_ids and src not in rel_ids:
            errors.append(f"{xml_path}: Relationship '{rid}' has dangling source '{src}'")
        if tgt not in el_ids and tgt not in rel_ids:
            errors.append(f"{xml_path}: Relationship '{rid}' has dangling target '{tgt}'")

    for view in root.findall("./a:views/a:diagrams/a:view", ns):
        vid = view.attrib.get("identifier", "<unnamed-view>")
        view_nodes: Set[str] = set()
        view_node_elements: Dict[str, str] = {}

        def check_nodes(parent: ET.Element) -> None:
            boxes: List[Tuple[str, Tuple[int, int, int, int]]] = []
            for node in parent.findall("./a:node", ns):
                nid = node.attrib.get("identifier", "")
                eref = node.attrib.get("elementRef", "")
                if nid:
                    view_nodes.add(nid)
                    view_node_elements[nid] = eref
                if eref and eref not in el_ids:
                    errors.append(f"{xml_path}: View '{vid}' node '{nid}' has dangling elementRef '{eref}'")
                try:
                    box = (
                        int(node.attrib["x"]),
                        int(node.attrib["y"]),
                        int(node.attrib["w"]),
                        int(node.attrib["h"]),
                    )
                    if box[2] <= 0 or box[3] <= 0:
                        errors.append(f"{xml_path}: View '{vid}' node '{nid}' has non-positive bounds {box}")
                    else:
                        for oid, obox in boxes:
                            if _boxes_overlap(box, obox):
                                errors.append(
                                    f"{xml_path}: View '{vid}' overlapping sibling nodes '{oid}' {obox} and '{nid}' {box}"
                                )
                        boxes.append((nid, box))
                except (KeyError, ValueError):
                    errors.append(f"{xml_path}: View '{vid}' node '{nid}' missing integer x/y/w/h attributes")
                check_nodes(node)

        check_nodes(view)

        for conn in view.findall("./a:connection", ns):
            cid = conn.attrib.get("identifier", "<unnamed-conn>")
            rref = conn.attrib.get("relationshipRef", "")
            conn_src = conn.attrib.get("source", "")
            conn_tgt = conn.attrib.get("target", "")
            if rref and rref not in rel_ids:
                errors.append(f"{xml_path}: View '{vid}' connection '{cid}' has dangling relationshipRef '{rref}'")
            if conn_src not in view_nodes or conn_tgt not in view_nodes:
                errors.append(f"{xml_path}: View '{vid}' connection '{cid}' references unknown view node")
            elif rref and rref in rel_endpoints:
                rel_src, rel_tgt = rel_endpoints[rref]
                src_eref = view_node_elements.get(conn_src, "")
                tgt_eref = view_node_elements.get(conn_tgt, "")
                if src_eref != rel_src:
                    errors.append(
                        f"{xml_path}: View '{vid}' connection '{cid}' source node '{conn_src}' elementRef '{src_eref}' does not match relationship '{rref}' source '{rel_src}'"
                    )
                if tgt_eref != rel_tgt:
                    errors.append(
                        f"{xml_path}: View '{vid}' connection '{cid}' target node '{conn_tgt}' elementRef '{tgt_eref}' does not match relationship '{rref}' target '{rel_tgt}'"
                    )

    return errors


# ---------------------------------------------------------------------------
# Live Repository Inventory Inspection Helpers
# ---------------------------------------------------------------------------
def count_live_drivers(drivers_dir: Path) -> List[str]:
    """Inspect poc/aerleon_multivendor/src/drivers/*.py via AST for IEnforcementDriver subclasses."""
    found: List[str] = []
    if not drivers_dir.is_dir():
        return found
    for py_file in sorted(drivers_dir.glob("*.py")):
        if py_file.name in ("__init__.py", "base.py"):
            continue
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                base_names = [
                    b.id if isinstance(b, ast.Name) else (b.attr if isinstance(b, ast.Attribute) else "")
                    for b in node.bases
                ]
                if "IEnforcementDriver" in base_names:
                    found.append(f"{py_file.name}:{node.name}")
    return found


def count_opa_deny_guardrails(rego_path: Path) -> int:
    if not rego_path.is_file():
        return 0
    text = rego_path.read_text(encoding="utf-8")
    return len(re.findall(r"(?m)^deny\s+contains\s+\w+\s+if\s*\{", text))


def collect_live_counts(repo_root: Path, arch_dir: Path) -> Dict[str, Any]:
    adr_dir = arch_dir / "adr"
    adrs = sorted(adr_dir.glob("ADR-*.md")) if adr_dir.is_dir() else []
    openspec_specs = (
        sorted((repo_root / "openspec" / "specs").glob("*/spec.md"))
        if (repo_root / "openspec" / "specs").is_dir()
        else []
    )
    schemas = (
        sorted((repo_root / "specs" / "schemas").glob("*.json"))
        if (repo_root / "specs" / "schemas").is_dir()
        else []
    )

    poc_root = repo_root / "poc" / "aerleon_multivendor"
    drivers = count_live_drivers(poc_root / "src" / "drivers")

    exporter_modules = [
        name for name in VENDOR_EXPORTER_MODULES if (poc_root / "src" / name).is_file()
    ]

    topo_path = poc_root / "data" / "routing_topology.json"
    vendor_platforms: Set[str] = set()
    if topo_path.is_file():
        try:
            topo_data = json.loads(topo_path.read_text(encoding="utf-8"))
            eps = topo_data.get("enforcement_points", _MISSING)
            if isinstance(eps, dict):
                for ep_info in eps.values():
                    vendor = ep_info.get("vendor", _MISSING) if isinstance(ep_info, dict) else _MISSING
                    if isinstance(vendor, str) and vendor:
                        vendor_platforms.add(vendor)
        except json.JSONDecodeError:
            pass

    opa_guardrails = count_opa_deny_guardrails(poc_root / "policies" / "guardrails.rego")
    archimate_dir = arch_dir / "archimate"
    archimate_xmls = (
        [
            p
            for p in sorted(archimate_dir.glob("*.xml"))
            if ARCHIMATE_NS in p.read_text(encoding="utf-8", errors="ignore")[:1024]
        ]
        if archimate_dir.is_dir()
        else []
    )

    return {
        "adrs": len(adrs),
        "openspec_specs": len(openspec_specs),
        "schemas": len(schemas),
        "drivers": len(drivers),
        "vendor_exporter_modules": len(exporter_modules),
        "vendor_platforms": len(vendor_platforms),
        "opa_deny_guardrails": opa_guardrails,
        "archimate_models": len(archimate_xmls),
    }


# ---------------------------------------------------------------------------
# Master Verification Pipeline
# ---------------------------------------------------------------------------
def verify_architecture_drift(
    repo_root: Path,
    arch_dir: Optional[Path] = None,
    *,
    check_live_counts: bool = True,
) -> List[str]:
    """Run all Tier L Architecture-as-Code drift, hygiene, XML, contract & live-count checks."""
    repo_root = repo_root.resolve()
    arch_path = (arch_dir if arch_dir is not None else repo_root / "docs" / "architecture").resolve()

    if not arch_path.is_dir():
        return [f"Architecture directory not found: {arch_path}"]

    errors: List[str] = []
    link_re = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
    rfc1918_re = re.compile(
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
    )

    # (c) Typography, RFC 1918 lab IP, privacy & optional private-policy leak scan across .md/.puml/.xml
    effective_leak_patterns = load_effective_leak_patterns(repo_root)
    for text_file in sorted(
        p for p in arch_path.rglob("*") if p.is_file() and p.suffix.lower() in (".md", ".puml", ".xml")
    ):
        content = text_file.read_text(encoding="utf-8")
        if "\u2194" in content:
            errors.append(f"{text_file}: Contains WeasyPrint-unsafe Unicode U+2194 arrow")

        m_ip = rfc1918_re.search(content)
        if m_ip:
            line_no = content.count("\n", 0, m_ip.start()) + 1
            errors.append(
                f"{text_file}:{line_no}: Private RFC 1918 lab IP '{m_ip.group(0)}' detected (use RFC 5737 / neutral ranges)"
            )

        for pat, flags, desc in effective_leak_patterns:
            m_leak = re.search(pat, content, flags)
            if m_leak:
                line_no = content.count("\n", 0, m_leak.start()) + 1
                errors.append(f"{text_file}:{line_no}: {desc} -> matched '{m_leak.group(0)}'")

        # Broken relative Markdown links
        if text_file.suffix.lower() == ".md":
            stripped = re.sub(r"```.*?```", "", content, flags=re.DOTALL)
            for m_link in link_re.finditer(stripped):
                raw = m_link.group(1).strip()
                if not raw or raw.startswith(("#", "http://", "https://", "mailto:")):
                    continue
                target = raw.split()[0].split("#", 1)[0]
                if target and not (text_file.parent / target).resolve().exists():
                    errors.append(f"{text_file}: Broken relative Markdown link '{raw}'")

    # (a) MADR 4.0 ADRs + Re-Check / Invalidation Triggers + adr/README.md registration
    adr_dir = arch_path / "adr"
    if not adr_dir.is_dir():
        errors.append(f"Missing ADR directory: {adr_dir}")
    else:
        readme = adr_dir / "README.md"
        if not readme.is_file():
            errors.append(f"Missing ADR index file: {readme}")
            readme_text = ""
        else:
            readme_text = readme.read_text(encoding="utf-8")

        adr_files = sorted(adr_dir.glob("ADR-*.md"))
        if not adr_files:
            errors.append(f"No ADR-*.md files found in {adr_dir}")
        for adr in adr_files:
            txt = adr.read_text(encoding="utf-8")
            for label, pat in REQUIRED_MADR_PATTERNS:
                if not re.search(pat, txt):
                    errors.append(f"{adr}: Missing required MADR 4.0 section: {label}")
            if readme_text and adr.name not in readme_text:
                errors.append(f"{readme}: Unregistered ADR '{adr.name}'")

    # (b) Pure-vector .puml <-> .svg 1:1 parity & zero <foreignObject>
    puml_files = sorted(arch_path.rglob("*.puml"))
    svg_files = sorted(arch_path.rglob("*.svg"))
    puml_stems = {p.with_suffix("") for p in puml_files}
    svg_stems = {s.with_suffix("") for s in svg_files}

    for puml in puml_files:
        if puml.with_suffix("") not in svg_stems:
            errors.append(f"Missing rendered SVG for PlantUML source: {puml}")

    for svg in svg_files:
        # Bespoke branding/hero SVGs under docs/architecture/assets/ do not require a .puml source,
        # while all diagram SVGs (diagrams/, archimate/views/) strictly enforce 1:1 .puml parity.
        is_branding_asset = "assets" in svg.relative_to(arch_path).parts
        if not is_branding_asset and svg.with_suffix("") not in puml_stems:
            errors.append(f"Orphan SVG without matching .puml source (1:1 parity violation): {svg}")
        stxt = svg.read_text(encoding="utf-8", errors="ignore")
        if "<svg" not in stxt.lower():
            errors.append(f"{svg}: Invalid SVG root (missing <svg>)")
        if "<foreignobject" in stxt.lower():
            errors.append(f"{svg}: PDF-unsafe <foreignObject> tag detected")
        if "\u2194" in stxt:
            errors.append(f"{svg}: Contains WeasyPrint-unsafe Unicode U+2194 arrow")
        for pat, flags, desc in effective_leak_patterns:
            m_leak = re.search(pat, stxt, flags)
            if m_leak:
                line_no = stxt.count("\n", 0, m_leak.start()) + 1
                errors.append(f"{svg}:{line_no}: {desc} -> matched '{m_leak.group(0)}'")

    # (d) ArchiMate 3.2 XML validation
    archimate_xml_count = 0
    for xml_file in sorted(arch_path.rglob("*.xml")):
        head = xml_file.read_text(encoding="utf-8", errors="ignore")[:1024]
        if ARCHIMATE_NS in head or xml_file.parent.name == "archimate":
            archimate_xml_count += 1
            errors.extend(validate_archimate_xml(xml_file, repo_root=repo_root, adr_dir=adr_dir))

    # (e) Live-count parity & JSON schema checks
    if check_live_counts:
        counts = collect_live_counts(repo_root, arch_path)
        if counts["adrs"] < EXPECTED_BASELINES["min_adrs"]:
            errors.append(
                f"Live-count parity failure: expected >= {EXPECTED_BASELINES['min_adrs']} ADRs, found {counts['adrs']}"
            )
        if counts["openspec_specs"] < EXPECTED_BASELINES["min_openspec_specs"]:
            errors.append(
                f"Live-count parity failure: expected >= {EXPECTED_BASELINES['min_openspec_specs']} OpenSpec specs, found {counts['openspec_specs']}"
            )
        if counts["schemas"] < EXPECTED_BASELINES["min_schemas"]:
            errors.append(
                f"Live-count parity failure: expected >= {EXPECTED_BASELINES['min_schemas']} JSON schemas, found {counts['schemas']}"
            )
        if counts["drivers"] != EXPECTED_BASELINES["exact_drivers"]:
            errors.append(
                f"Live-count parity failure: expected {EXPECTED_BASELINES['exact_drivers']} pluggable drivers, found {counts['drivers']}"
            )
        if counts["vendor_exporter_modules"] != EXPECTED_BASELINES["exact_vendor_exporter_modules"]:
            errors.append(
                f"Live-count parity failure: expected {EXPECTED_BASELINES['exact_vendor_exporter_modules']} vendor exporter modules, found {counts['vendor_exporter_modules']}"
            )
        if counts["vendor_platforms"] != EXPECTED_BASELINES["exact_vendor_platforms"]:
            errors.append(
                f"Live-count parity failure: expected {EXPECTED_BASELINES['exact_vendor_platforms']} vendor platforms in routing_topology.json, found {counts['vendor_platforms']}"
            )
        if counts["opa_deny_guardrails"] < EXPECTED_BASELINES["min_opa_deny_guardrails"]:
            errors.append(
                f"Live-count parity failure: expected >= {EXPECTED_BASELINES['min_opa_deny_guardrails']} OPA deny guardrails, found {counts['opa_deny_guardrails']}"
            )
        if archimate_xml_count < EXPECTED_BASELINES["min_archimate_models"]:
            errors.append(
                f"Live-count parity failure: expected >= {EXPECTED_BASELINES['min_archimate_models']} ArchiMate 3.2 XML model, found {archimate_xml_count}"
            )

        # (f) Executable JSON contract checks using _MISSING sentinel
        schema_pairs = (
            (
                repo_root / "poc" / "aerleon_multivendor" / "data" / "routing_topology.json",
                repo_root / "specs" / "schemas" / "routing_topology.schema.json",
            ),
            (
                repo_root / "poc" / "aerleon_multivendor" / "output" / "enforcement_routing_plan.json",
                repo_root / "specs" / "schemas" / "enforcement_routing_plan.schema.json",
            ),
        )
        for data_path, schema_path in schema_pairs:
            if not data_path.is_file():
                errors.append(f"Missing required schema-validated data file: {data_path}")
                continue
            if not schema_path.is_file():
                errors.append(f"Missing required JSON schema file: {schema_path}")
                continue
            try:
                data_obj = json.loads(data_path.read_text(encoding="utf-8"))
                schema_obj = json.loads(schema_path.read_text(encoding="utf-8"))
                for err in validate_json_schema(data_obj, schema_obj):
                    errors.append(f"Schema contract violation ({data_path.name} vs {schema_path.name}): {err}")
            except json.JSONDecodeError as exc:
                errors.append(f"JSON parse error validating {data_path}: {exc}")

    return errors


def main(argv: Optional[Sequence[str]] = None) -> int:
    default_repo = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Tier L Architecture-as-Code Drift, Hygiene & Fitness Validator."
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=default_repo,
        help="Path to repository root (default: parent of scripts/).",
    )
    parser.add_argument(
        "--arch-dir",
        type=Path,
        default=None,
        help="Path to architecture directory (default: <repo>/docs/architecture).",
    )
    parser.add_argument(
        "--skip-live-counts",
        action="store_true",
        help="Skip repository-wide live-count parity checks (hygiene/XML only).",
    )
    args = parser.parse_args(argv)

    errors = verify_architecture_drift(
        args.repo,
        args.arch_dir,
        check_live_counts=not args.skip_live_counts,
    )
    if errors:
        print(f"FAIL: {len(errors)} architecture drift/hygiene error(s) detected:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("PASS: All Tier L Architecture-as-Code drift, hygiene, XML & live-count fitness checks succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
