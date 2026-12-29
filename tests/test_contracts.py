"""
Executable Contract Tests (Layer 5 Fitness Functions)

Validates all live PoC YAML and JSON artifacts against JSON Schema Draft 2020-12
contracts under specs/schemas/*.json using BOTH:
  1. The pure-stdlib _MISSING-sentinel validator in scripts/verify_architecture_drift.py
  2. jsonschema.Draft202012Validator when the optional jsonschema package is installed

Includes strict negative tests proving missing required keys, explicit JSON null values,
leading-zero CIDRs, out-of-range port strings, and invalid NAT payloads all fail loudly.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
SCHEMAS_DIR = REPO_ROOT / "specs" / "schemas"
POC_DIR = REPO_ROOT / "poc" / "aerleon_multivendor"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verify_architecture_drift import _MISSING, validate_json_schema  # noqa: E402

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None

try:
    import jsonschema  # type: ignore
except ImportError:  # pragma: no cover
    jsonschema = None


def _parse_scalar(raw: str) -> Any:
    raw = raw.strip()
    if (raw.startswith('"') and raw.endswith('"')) or (raw.startswith("'") and raw.endswith("'")):
        return raw[1:-1]
    if raw.lower() == "true":
        return True
    if raw.lower() == "false":
        return False
    if raw.lower() in ("null", "~"):
        return None
    if raw.isdigit() or (raw.startswith("-") and raw[1:].isdigit()):
        return int(raw)
    return raw


def _minimal_stdlib_yaml_load(text: str) -> Any:
    """
    Minimal fallback YAML subset parser used ONLY when PyYAML is not installed.
    Supports nested mappings, block sequences of scalars, and block sequences of mappings.
    """
    raw_lines: List[tuple[int, str]] = []
    for line in text.splitlines():
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            continue
        # Strip inline comments outside quotes
        in_quote = None
        cleaned_chars = []
        for ch in stripped:
            if ch in ('"', "'"):
                if in_quote is None:
                    in_quote = ch
                elif in_quote == ch:
                    in_quote = None
            if ch == "#" and in_quote is None:
                break
            cleaned_chars.append(ch)
        cleaned = "".join(cleaned_chars).rstrip()
        if not cleaned:
            continue
        indent = len(line) - len(stripped)
        raw_lines.append((indent, cleaned))

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(raw_lines):
            return {}, idx
        indent, content = raw_lines[idx]
        if content.startswith("- "):
            items: List[Any] = []
            while idx < len(raw_lines) and raw_lines[idx][0] == indent and raw_lines[idx][1].startswith("- "):
                item_text = raw_lines[idx][1][2:].strip()
                if ":" in item_text and not item_text.startswith(('"', "'")):
                    key, _, val_part = item_text.partition(":")
                    obj: Dict[str, Any] = {}
                    val_part = val_part.strip()
                    idx += 1
                    if val_part:
                        obj[key.strip()] = _parse_scalar(val_part)
                    else:
                        child, idx = parse_block(idx, indent + 2)
                        obj[key.strip()] = child
                    while idx < len(raw_lines) and raw_lines[idx][0] > indent:
                        sub_indent, sub_line = raw_lines[idx]
                        sk, _, sv = sub_line.partition(":")
                        sv = sv.strip()
                        idx += 1
                        if sv:
                            obj[sk.strip()] = _parse_scalar(sv)
                        else:
                            child, idx = parse_block(idx, sub_indent + 1)
                            obj[sk.strip()] = child
                    items.append(obj)
                else:
                    items.append(_parse_scalar(item_text))
                    idx += 1
            return items, idx

        mapping: Dict[str, Any] = {}
        while idx < len(raw_lines) and raw_lines[idx][0] >= min_indent:
            cur_indent, cur_line = raw_lines[idx]
            if cur_indent != indent:
                break
            key, _, val_part = cur_line.partition(":")
            val_part = val_part.strip()
            idx += 1
            if val_part:
                mapping[key.strip()] = _parse_scalar(val_part)
            else:
                if idx < len(raw_lines) and raw_lines[idx][0] > cur_indent:
                    child, idx = parse_block(idx, cur_indent + 1)
                    mapping[key.strip()] = child
                else:
                    mapping[key.strip()] = {}
        return mapping, idx

    result, _ = parse_block(0, 0)
    return result


def _load_yaml(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    if yaml is not None:
        return yaml.safe_load(text)
    return _minimal_stdlib_yaml_load(text)


def _load_schema(name: str) -> Dict[str, Any]:
    schema_path = SCHEMAS_DIR / name
    assert schema_path.is_file(), f"Missing schema file: {schema_path}"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema"
    return schema


def _validate_both(instance: Any, schema: Dict[str, Any]) -> List[str]:
    stdlib_errors = validate_json_schema(instance, schema)
    if jsonschema is not None:
        validator = jsonschema.Draft202012Validator(schema)
        lib_errors = [e.message for e in validator.iter_errors(instance)]
        # Both validators must agree on pass vs fail
        assert bool(stdlib_errors) == bool(lib_errors), (
            f"Validator disagreement! stdlib={stdlib_errors!r}, jsonschema={lib_errors!r}"
        )
    return stdlib_errors


# ---------------------------------------------------------------------------
# Positive Contract Tests: Live PoC Artifacts
# ---------------------------------------------------------------------------
def test_policies_yaml_conforms_to_schema() -> None:
    schema = _load_schema("policies.schema.json")
    data = _load_yaml(POC_DIR / "policies" / "policies.yaml")
    errors = _validate_both(data, schema)
    assert errors == []
    assert len(data["policy"]["terms"]) == 10


def test_networks_yaml_conforms_to_schema() -> None:
    schema = _load_schema("networks.schema.json")
    data = _load_yaml(POC_DIR / "policies" / "networks.yaml")
    errors = _validate_both(data, schema)
    assert errors == []
    assert len(data["networks"]) == 10


def test_services_yaml_conforms_to_schema() -> None:
    schema = _load_schema("services.schema.json")
    data = _load_yaml(POC_DIR / "policies" / "services.yaml")
    errors = _validate_both(data, schema)
    assert errors == []
    assert len(data["services"]) == 9


def test_nat_policies_yaml_conforms_to_schema() -> None:
    schema = _load_schema("nat_policies.schema.json")
    data = _load_yaml(POC_DIR / "policies" / "nat_policies.yaml")
    errors = _validate_both(data, schema)
    assert errors == []
    assert len(data["nat_rules"]) == 3
    # M3: STATIC_1TO1 external_ip uses RFC 5737 198.51.100.15/32 (no collision with us-east-datacenter)
    static_rule = [r for r in data["nat_rules"] if r["type"] == "STATIC_1TO1"][0]
    assert static_rule["external_ip"] == "198.51.100.15/32"


def test_routing_topology_json_conforms_to_schema() -> None:
    schema = _load_schema("routing_topology.schema.json")
    data = json.loads((POC_DIR / "data" / "routing_topology.json").read_text(encoding="utf-8"))
    errors = _validate_both(data, schema)
    assert errors == []
    assert len(data["enforcement_points"]) == 8


def test_enforcement_routing_plan_json_conforms_to_schema() -> None:
    schema = _load_schema("enforcement_routing_plan.schema.json")
    data = json.loads((POC_DIR / "output" / "enforcement_routing_plan.json").read_text(encoding="utf-8"))
    errors = _validate_both(data, schema)
    assert errors == []
    assert len(data) == 10


@pytest.mark.parametrize(
    "payload",
    [
        {
            "request_id": "REQ-01",
            "consumer_app": "AP_BILLING_PROD",
            "consumer_zone": "ZONE_AWS_PROD",
            "provider_app": "AP_PAYMENT_PCI",
            "provider_zone": "ZONE_AZURE_PCI",
            "protocol": "TCP",
            "port": 443,
            "lease_duration_days": 90,
            "ticket_ref": "SEC-8921",
            "source_subnet": "10.100.1.0/24",
            "destination_cidr": "10.200.1.0/24",
        },
        {
            "request_id": "REQ-05",
            "consumer_app": "INFECTED_HOST_ISOLATION",
            "consumer_zone": "ZONE_AWS_PROD",
            "provider_app": "ALL_TARGET_ZONES",
            "provider_zone": "ZONE_AWS_PROD",
            "protocol": "IP",
            "port": 0,
            "lease_duration_days": 1,
            "is_emergency_quarantine": True,
            "ticket_ref": "INCIDENT-0099",
            "source_subnet": "10.100.1.99/32",
            "destination_cidr": "0.0.0.0/0",
        },
    ],
)
def test_opa_request_payloads_conform_to_schema(payload: Dict[str, Any]) -> None:
    schema = _load_schema("opa_request_input.schema.json")
    errors = _validate_both(payload, schema)
    assert errors == []


# ---------------------------------------------------------------------------
# Negative Contract Tests: Missing Keys vs Explicit JSON Null (_MISSING sentinel)
# ---------------------------------------------------------------------------
def test_missing_key_vs_json_null_distinction_on_policies() -> None:
    schema = _load_schema("policies.schema.json")
    base = _load_yaml(POC_DIR / "policies" / "policies.yaml")

    # 1. Missing required key 'action'
    missing_case = copy.deepcopy(base)
    del missing_case["policy"]["terms"][0]["action"]
    missing_errors = _validate_both(missing_case, schema)
    assert any("Missing required property 'action'" in e for e in missing_errors)

    # 2. Explicit JSON null for 'action' (NOT missing, MUST fail type check loudly!)
    null_case = copy.deepcopy(base)
    null_case["policy"]["terms"][0]["action"] = None
    null_errors = _validate_both(null_case, schema)
    assert any("got null" in e for e in null_errors)
    assert not any("Missing required property 'action'" in e for e in null_errors)

    # Verify _MISSING sentinel is strictly distinct from None
    assert _MISSING is not None
    assert _MISSING != None  # noqa: E711


def test_missing_key_and_json_null_fail_loudly_on_opa_input() -> None:
    schema = _load_schema("opa_request_input.schema.json")
    valid = {
        "request_id": "REQ-NEG",
        "consumer_app": "AP_BILLING_PROD",
        "consumer_zone": "ZONE_AWS_PROD",
        "provider_app": "AP_PAYMENT_PCI",
        "provider_zone": "ZONE_AZURE_PCI",
        "protocol": "TCP",
        "port": 443,
        "lease_duration_days": 30,
        "ticket_ref": "SEC-1000",
        "source_subnet": "10.100.1.0/24",
        "destination_cidr": "10.200.1.0/24",
    }

    missing_ticket = copy.deepcopy(valid)
    del missing_ticket["ticket_ref"]
    errs_missing = _validate_both(missing_ticket, schema)
    assert any("Missing required property 'ticket_ref'" in e for e in errs_missing)

    null_ticket = copy.deepcopy(valid)
    null_ticket["ticket_ref"] = None
    errs_null = _validate_both(null_ticket, schema)
    assert any("got null" in e for e in errs_null)

    # Boolean must never pass integer type check (Python isinstance(True, int) trap!)
    bool_port = copy.deepcopy(valid)
    bool_port["port"] = True
    errs_bool = _validate_both(bool_port, schema)
    assert any("Expected type ['integer']" in e for e in errs_bool)


def test_invalid_enums_cidrs_and_additional_properties_fail_loudly() -> None:
    # Invalid vendor enum in routing_topology
    topo_schema = _load_schema("routing_topology.schema.json")
    topo = json.loads((POC_DIR / "data" / "routing_topology.json").read_text(encoding="utf-8"))
    bad_vendor = copy.deepcopy(topo)
    bad_vendor["enforcement_points"]["aws-nsg-billing"]["vendor"] = "UNSUPPORTED_VENDOR"
    assert _validate_both(bad_vendor, topo_schema)

    # Leading-zero CIDR rejected in routing_topology
    leading_zero_topo = copy.deepcopy(topo)
    leading_zero_topo["zones"]["aws-eu-west-vpc"]["subnets"] = ["010.100.0.0/16"]
    assert _validate_both(leading_zero_topo, topo_schema)

    # Invalid CIDR & leading-zero CIDR in networks
    net_schema = _load_schema("networks.schema.json")
    nets = _load_yaml(POC_DIR / "policies" / "networks.yaml")
    for bad_val in ("999.999.1.1/32", "010.100.1.10/32", "10.100.1.01/32", "10.100.1.0/08"):
        bad_cidr = copy.deepcopy(nets)
        bad_cidr["networks"]["AP_BILLING_WEB"]["values"] = [bad_val]
        assert _validate_both(bad_cidr, net_schema), f"Expected CIDR {bad_val!r} to be rejected"

    # Out-of-range integer & string ports, leading-zero ports, & null protocol in services
    svc_schema = _load_schema("services.schema.json")
    svcs = _load_yaml(POC_DIR / "policies" / "services.yaml")
    for bad_port in (70000, 0, "0", "0443", "65536", "99999", "1000-70000"):
        bad_svc = copy.deepcopy(svcs)
        bad_svc["services"]["HTTPS"]["port"] = bad_port
        assert _validate_both(bad_svc, svc_schema), f"Expected port {bad_port!r} to be rejected"

    # Valid port range string & "any" pass cleanly
    for good_port in ("1024-2048", "1", "65535", "any", 443):
        good_svc = copy.deepcopy(svcs)
        good_svc["services"]["HTTPS"]["port"] = good_port
        assert _validate_both(good_svc, svc_schema) == []

    null_svc = copy.deepcopy(svcs)
    null_svc["services"]["HTTPS"]["protocol"] = None
    assert _validate_both(null_svc, svc_schema)

    # Additional property and null array in enforcement_routing_plan
    plan_schema = _load_schema("enforcement_routing_plan.schema.json")
    plan = json.loads((POC_DIR / "output" / "enforcement_routing_plan.json").read_text(encoding="utf-8"))
    bad_plan = copy.deepcopy(plan)
    bad_plan[0]["unexpected_field"] = "boom"
    assert _validate_both(bad_plan, plan_schema)

    null_plan = copy.deepcopy(plan)
    null_plan[0]["traversed_enforcement_points"] = None
    assert _validate_both(null_plan, plan_schema)


def test_nat_policies_schema_negative_cases() -> None:
    schema = _load_schema("nat_policies.schema.json")
    base = _load_yaml(POC_DIR / "policies" / "nat_policies.yaml")

    # Unknown NAT type fails
    bad_type = copy.deepcopy(base)
    bad_type["nat_rules"][0]["type"] = "MASQUERADE"
    assert _validate_both(bad_type, schema)

    # Missing required translated_destination on DNAT fails
    missing_dst = copy.deepcopy(base)
    del missing_dst["nat_rules"][0]["translated_destination"]
    assert _validate_both(missing_dst, schema)

    # Leading-zero CIDR on STATIC_1TO1 fails
    leading_zero = copy.deepcopy(base)
    leading_zero["nat_rules"][2]["external_ip"] = "198.051.100.15/32"
    assert _validate_both(leading_zero, schema)

    # Explicit null on required field fails
    null_field = copy.deepcopy(base)
    null_field["nat_rules"][1]["original_source"] = None
    assert _validate_both(null_field, schema)

    # Unexpected extra field fails
    extra_field = copy.deepcopy(base)
    extra_field["nat_rules"][2]["unexpected"] = True
    assert _validate_both(extra_field, schema)
