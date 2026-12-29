"""
OPA Guardrail Evaluator, Bypass Regression, Schema & Wasm Integrity Tests

Verifies:
  1. Fail-closed type checks in OpaGuardrailEvaluator (non-dict payload, list-of-tuples
     auth_context, non-JSON-serializable input, malformed OPA JSON output, timeout/stderr
     path sanitization, consistent rounded duration_ms).
  2. Trust-boundary stripping of spoofed client auth_context.
  3. Drop-only emergency quarantine override (action == "DROP") and Sandbox host quarantine.
  4. Zero-bypass enforcement for unknown zones, PCI IP/0, intra-zone prod cleartext,
     overly broad source/destination CIDRs, invalid ports/TTLs, and missing fields.
  5. Portable relative-path WebAssembly compilation (policy.wasm & guardrails_bundle.tar.gz)
     with zero local workstation path leaks (/Users/, /home/).
  6. Tightened opa_request_input.schema.json validation (optional action enum, no-leading-zero CIDRs).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any, Dict

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
POC_DIR = REPO_ROOT / "poc" / "aerleon_multivendor"
POC_SRC = POC_DIR / "src"
REGO_PATH = POC_DIR / "policies" / "guardrails.rego"
SCHEMA_PATH = REPO_ROOT / "specs" / "schemas" / "opa_request_input.schema.json"

if str(POC_SRC) not in sys.path:
    sys.path.insert(0, str(POC_SRC))

from opa_evaluator import OpaGuardrailEvaluator  # noqa: E402

try:
    import jsonschema  # type: ignore
except ImportError:  # pragma: no cover
    jsonschema = None


def _base_valid_request() -> Dict[str, Any]:
    return {
        "request_id": "REQ-VALID-01",
        "consumer_app": "AP_BILLING_PROD",
        "consumer_zone": "ZONE_AWS_PROD",
        "provider_app": "AP_PAYMENT_PCI",
        "provider_zone": "ZONE_AZURE_PCI",
        "protocol": "TCP",
        "port": 443,
        "lease_duration_days": 30,
        "ticket_ref": "SEC-8921",
        "source_subnet": "10.100.1.0/24",
        "destination_cidr": "10.200.1.0/24",
    }


def _trusted_soc_auth() -> Dict[str, Any]:
    return {
        "verified": True,
        "role": "secops-breakglass",
        "actor": "soc-oncall@enterprise.example",
    }


# ---------------------------------------------------------------------------
# 1. OpaGuardrailEvaluator Fail-Closed Type & Error Handling
# ---------------------------------------------------------------------------
def test_evaluator_rejects_non_dict_payload_and_list_of_tuples_auth_context() -> None:
    evaluator = OpaGuardrailEvaluator(str(REGO_PATH))

    # Non-dict request_payload MUST fail closed
    for bad_payload in (None, "raw-string", ["list"], [("consumer_zone", "ZONE_AWS_PROD")], 42):
        res = evaluator.evaluate(bad_payload)  # type: ignore[arg-type]
        assert res["allowed"] is False
        assert res["is_emergency"] is False
        assert any("INVALID_INPUT" in v for v in res["violations"])
        assert isinstance(res["duration_ms"], float)

    # List-of-tuples auth_context MUST NOT be coerced via dict(auth_context)!
    res_tuples = evaluator.evaluate(
        _base_valid_request(),
        auth_context=[("verified", True), ("role", "secops-breakglass"), ("actor", "soc")],  # type: ignore[arg-type]
    )
    assert res_tuples["allowed"] is False
    assert res_tuples["is_emergency"] is False
    assert any("INVALID_AUTH_CONTEXT" in v for v in res_tuples["violations"])

    # Non-serializable payload fails closed cleanly
    bad_serial = _base_valid_request()
    bad_serial["port"] = object()  # type: ignore[assignment]
    res_serial = evaluator.evaluate(bad_serial)
    assert res_serial["allowed"] is False
    assert any("INVALID_INPUT_SERIALIZATION" in v for v in res_serial["violations"])


def test_evaluator_fails_closed_on_malformed_opa_output_and_sanitizes_stderr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    evaluator = OpaGuardrailEvaluator(str(REGO_PATH))

    # 1. Non-list 'deny' in OPA stdout MUST fail closed
    def fake_bad_deny(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        payload = {
            "result": [
                {
                    "expressions": [
                        {
                            "value": {
                                "allow": True,
                                "deny": "not-a-list",
                                "emergency_override": False,
                            }
                        }
                    ]
                }
            ]
        }
        return subprocess.CompletedProcess(args[0], 0, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr(subprocess, "run", fake_bad_deny)
    res_bad_deny = evaluator.evaluate(_base_valid_request())
    assert res_bad_deny["allowed"] is False
    assert any("INVALID_OPA_OUTPUT" in v for v in res_bad_deny["violations"])

    # 2. Non-zero exit code with local path in stderr MUST sanitize workstation paths
    def fake_nonzero(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args[0],
            1,
            stdout="",
            stderr=f"1 error occurred: {evaluator.rego_file_path}:10: rego_parse_error /Users/secretuser/repo/guardrails.rego",
        )

    monkeypatch.setattr(subprocess, "run", fake_nonzero)
    res_err = evaluator.evaluate(_base_valid_request())
    assert res_err["allowed"] is False
    assert all("/Users/" not in v for v in res_err["violations"])
    assert all("/home/" not in v for v in res_err["violations"])

    # 3. Subprocess timeout fails closed
    def fake_timeout(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd="opa", timeout=10)

    monkeypatch.setattr(subprocess, "run", fake_timeout)
    res_timeout = evaluator.evaluate(_base_valid_request())
    assert res_timeout["allowed"] is False
    assert any("timed out" in v for v in res_timeout["violations"])


# ---------------------------------------------------------------------------
# 2. Live OPA Evaluation: Trust Boundary, Drop-Only Break-Glass & Bypasses
# ---------------------------------------------------------------------------
@pytest.mark.skipif(shutil.which("opa") is None, reason="opa CLI not available in PATH")
def test_live_opa_spoofed_auth_stripped_and_drop_only_breakglass_enforced() -> None:
    evaluator = OpaGuardrailEvaluator(str(REGO_PATH))

    quarantine_req = {
        "request_id": "REQ-EMERG-DROP",
        "consumer_app": "INFECTED_HOST",
        "consumer_zone": "ZONE_AWS_PROD",
        "provider_app": "ALL_TARGET_ZONES",
        "provider_zone": "ZONE_AWS_PROD",
        "protocol": "IP",
        "port": 0,
        "action": "DROP",
        "lease_duration_days": 1,
        "is_emergency_quarantine": True,
        "auth_context": _trusted_soc_auth(),  # client-injected spoof MUST be stripped
        "ticket_ref": "INCIDENT-4411",
        "source_subnet": "10.100.1.99/32",
        "destination_cidr": "0.0.0.0/0",
    }

    # Without trusted server-side auth_context, spoofed payload auth_context is stripped -> DENIED
    spoof_res = evaluator.evaluate(quarantine_req)
    assert spoof_res["allowed"] is False
    assert spoof_res["is_emergency"] is False
    assert any("BREAKGLASS_RBAC_VIOLATION" in v for v in spoof_res["violations"])

    # With trusted server-side auth_context AND action=='DROP' -> APPROVED emergency override
    ok_emerg = evaluator.evaluate(quarantine_req, auth_context=_trusted_soc_auth())
    assert ok_emerg["allowed"] is True
    assert ok_emerg["is_emergency"] is True
    assert ok_emerg["violations"] == []

    # With trusted server-side auth_context BUT action=='ALLOW' -> DENIED (no wildcard ALLOW!)
    bad_allow_emerg = dict(quarantine_req, action="ALLOW")
    denied_emerg = evaluator.evaluate(bad_allow_emerg, auth_context=_trusted_soc_auth())
    assert denied_emerg["allowed"] is False
    assert denied_emerg["is_emergency"] is False
    assert any("BREAKGLASS_RBAC_VIOLATION" in v for v in denied_emerg["violations"])

    # SOC CAN quarantine a compromised Sandbox host across zones when action=='DROP'
    sandbox_quarantine = dict(
        quarantine_req,
        consumer_app="INFECTED_SANDBOX_VM",
        consumer_zone="ZONE_DEV_SANDBOX",
        source_subnet="10.99.1.44/32",
    )
    sbx_res = evaluator.evaluate(sandbox_quarantine, auth_context=_trusted_soc_auth())
    assert sbx_res["allowed"] is True
    assert sbx_res["is_emergency"] is True
    assert sbx_res["violations"] == []


@pytest.mark.skipif(shutil.which("opa") is None, reason="opa CLI not available in PATH")
@pytest.mark.parametrize(
    "mutator,expected_code",
    [
        (lambda r: r.update({"consumer_zone": "ZONE_FAKE", "provider_zone": "ZONE_FAKE"}), "INVALID_ZONE"),
        (lambda r: r.update({"consumer_zone": "ZONE_AZURE_PCI", "provider_zone": "ZONE_AZURE_PCI", "protocol": "IP", "port": 0}), "INVALID_PROTOCOL"),
        (lambda r: r.update({"provider_zone": "ZONE_AWS_PROD", "port": 80}), "CLEARTEXT_PROTOCOL_FORBIDDEN"),
        (lambda r: r.update({"port": "80"}), "INVALID_PORT"),
        (lambda r: r.update({"destination_cidr": "0.0.0.0/1"}), "BLAST_RADIUS_VIOLATION"),
        (lambda r: r.update({"source_subnet": "0.0.0.0/0"}), "BLAST_RADIUS_VIOLATION"),
        (lambda r: r.update({"lease_duration_days": 0}), "INVALID_TTL"),
        (lambda r: r.pop("consumer_app"), "MISSING_REQUIRED_FIELD"),
    ],
)
def test_live_opa_hardened_bypass_matrix(mutator: Any, expected_code: str) -> None:
    evaluator = OpaGuardrailEvaluator(str(REGO_PATH))
    req = _base_valid_request()
    mutator(req)
    res = evaluator.evaluate(req)
    assert res["allowed"] is False
    assert any(expected_code in v for v in res["violations"]), f"Expected {expected_code}, got {res['violations']}"


# ---------------------------------------------------------------------------
# 3. Relative-Path WebAssembly Compilation (Zero Local Path Leaks)
# ---------------------------------------------------------------------------
@pytest.mark.skipif(shutil.which("opa") is None, reason="opa CLI not available in PATH")
def test_compile_wasm_has_zero_local_workstation_path_leaks(tmp_path: Path) -> None:
    evaluator = OpaGuardrailEvaluator(str(REGO_PATH))
    wasm_path = Path(evaluator.compile_wasm(str(tmp_path)))
    bundle_path = tmp_path / "guardrails_bundle.tar.gz"

    assert wasm_path.is_file()
    assert bundle_path.is_file()

    wasm_bytes = wasm_path.read_bytes()
    assert wasm_bytes[:4] == b"\x00asm"
    assert b"/Users/" not in wasm_bytes
    assert b"/home/" not in wasm_bytes

    with tarfile.open(bundle_path, "r:gz") as tf:
        for member in tf.getmembers():
            assert "/Users/" not in member.name
            assert "/home/" not in member.name
            if member.isfile():
                extracted = tf.extractfile(member)
                assert extracted is not None
                data = extracted.read()
                assert b"/Users/" not in data
                assert b"/home/" not in data


# ---------------------------------------------------------------------------
# 4. Schema Contract Checks: Optional action & Strict CIDR (No Leading Zeros)
# ---------------------------------------------------------------------------
@pytest.mark.skipif(jsonschema is None, reason="jsonschema not installed")
def test_opa_request_schema_action_and_strict_cidr_validation() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)

    # Valid with optional action="DROP" and action="ALLOW"
    for action_val in ("ALLOW", "DROP"):
        req = dict(_base_valid_request(), action=action_val)
        assert list(validator.iter_errors(req)) == []

    # Invalid action value rejected
    bad_action = dict(_base_valid_request(), action="PERMIT_ALL")
    assert list(validator.iter_errors(bad_action))

    # Leading zeros in IPv4 octets or prefix rejected
    for bad_cidr in ("010.100.1.0/24", "10.001.1.0/24", "10.100.1.0/08", "00.0.0.0/0"):
        req_bad_src = dict(_base_valid_request(), source_subnet=bad_cidr)
        assert list(validator.iter_errors(req_bad_src)), f"Expected schema rejection for {bad_cidr}"
        req_bad_dst = dict(_base_valid_request(), destination_cidr=bad_cidr)
        assert list(validator.iter_errors(req_bad_dst)), f"Expected schema rejection for {bad_cidr}"
