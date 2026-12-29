import copy
import json
import os
import re
import subprocess
import time
from typing import Any, Dict, Optional


_LOCAL_PATH_PATTERN = re.compile(r"(/(?:Users|home|private|var|tmp)/[^\s:\"']+|[A-Za-z]:\\[^\s:\"']+)")


class OpaGuardrailEvaluator:
    """
    Evaluates self-service access requests against Open Policy Agent (OPA)
    enterprise governance guardrails and compiles WebAssembly (.wasm) policy bundles.

    Security trust boundary:
      - Any caller-supplied `auth_context` embedded inside `request_payload` is
        ALWAYS stripped before OPA evaluation so untrusted clients cannot spoof
        break-glass RBAC claims.
      - Privileged `auth_context` claims may ONLY be supplied via the trusted
        server-side `auth_context` argument (representing verified JWT/mTLS claims).
    """

    def __init__(self, rego_file_path: str):
        self.rego_file_path = os.path.abspath(rego_file_path)
        if not os.path.exists(self.rego_file_path):
            raise FileNotFoundError(f"Rego guardrail file not found at: {self.rego_file_path}")

    def _sanitize_error_text(self, text: str) -> str:
        """Removes local absolute workstation paths from error diagnostics."""
        cleaned = text.replace(self.rego_file_path, os.path.basename(self.rego_file_path))
        cleaned = _LOCAL_PATH_PATTERN.sub(lambda m: os.path.basename(m.group(0)) or "<redacted-path>", cleaned)
        return cleaned.strip()

    @staticmethod
    def _fail_closed(violations: list[str], start_time: float) -> Dict[str, Any]:
        return {
            "allowed": False,
            "is_emergency": False,
            "violations": violations,
            "duration_ms": round((time.perf_counter() - start_time) * 1000.0, 2),
        }

    def evaluate(
        self,
        request_payload: Dict[str, Any],
        *,
        auth_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Runs OPA evaluation on the input request payload against the Rego guardrail policy.
        Strips any untrusted client-injected `auth_context` before injecting verified
        server-side `auth_context` (when provided).
        """
        start_time = time.perf_counter()

        # Fail-closed type checks before touching payload or auth_context
        if not isinstance(request_payload, dict):
            return self._fail_closed(
                ["INVALID_INPUT: request_payload must be a JSON object (dict)."],
                start_time,
            )

        if auth_context is not None and not isinstance(auth_context, dict):
            return self._fail_closed(
                ["INVALID_AUTH_CONTEXT: auth_context must be a dict or None."],
                start_time,
            )

        # Fail-closed trust boundary: never trust auth_context supplied inside raw client payload
        sanitized_payload: Dict[str, Any] = {
            k: v for k, v in request_payload.items() if k != "auth_context"
        }
        if auth_context is not None:
            sanitized_payload["auth_context"] = copy.deepcopy(auth_context)

        try:
            input_json = json.dumps(sanitized_payload)
        except (TypeError, ValueError) as exc:
            return self._fail_closed(
                [f"INVALID_INPUT_SERIALIZATION: Failed to serialize request payload: {exc}"],
                start_time,
            )

        cmd = [
            "opa",
            "eval",
            "-d",
            self.rego_file_path,
            "--stdin-input",
            "data.enterprise.firewall.guardrails",
        ]

        try:
            process = subprocess.run(
                cmd,
                input=input_json,
                text=True,
                capture_output=True,
                timeout=10,
            )
        except subprocess.TimeoutExpired:
            return self._fail_closed(
                ["OPA Execution Error: Evaluation timed out after 10s."],
                start_time,
            )
        except OSError as exc:
            return self._fail_closed(
                [f"OPA Execution Error: {self._sanitize_error_text(str(exc))}"],
                start_time,
            )

        if process.returncode != 0:
            sanitized_err = self._sanitize_error_text(process.stderr or "non-zero exit code")
            return self._fail_closed(
                [f"OPA Execution Error: {sanitized_err}"],
                start_time,
            )

        try:
            output = json.loads(process.stdout)
            results_list = output.get("result")
            if not isinstance(results_list, list) or not results_list:
                return self._fail_closed(
                    ["INVALID_OPA_OUTPUT: OPA returned an empty or malformed result list."],
                    start_time,
                )
            expressions = results_list[0].get("expressions")
            if not isinstance(expressions, list) or not expressions:
                return self._fail_closed(
                    ["INVALID_OPA_OUTPUT: OPA returned an empty or malformed expressions list."],
                    start_time,
                )
            result = expressions[0].get("value")
            if not isinstance(result, dict):
                return self._fail_closed(
                    ["INVALID_OPA_OUTPUT: OPA evaluation value is not a JSON object."],
                    start_time,
                )

            allowed = result.get("allow", False)
            denies = result.get("deny", [])
            emergency = result.get("emergency_override", False)

            if not isinstance(denies, (list, set)):
                return self._fail_closed(
                    ["INVALID_OPA_OUTPUT: 'deny' expression did not return a list or set."],
                    start_time,
                )

            if not isinstance(allowed, bool) or not isinstance(emergency, bool):
                return self._fail_closed(
                    ["INVALID_OPA_OUTPUT: 'allow' and 'emergency_override' must be booleans."],
                    start_time,
                )

            violations = list(denies)
            effective_emergency = emergency and len(violations) == 0
            effective_allowed = (allowed or effective_emergency) and len(violations) == 0

            return {
                "allowed": effective_allowed,
                "is_emergency": effective_emergency,
                "violations": violations,
                "duration_ms": round((time.perf_counter() - start_time) * 1000.0, 2),
            }
        except Exception as exc:
            return self._fail_closed(
                [f"Failed to parse OPA evaluation output: {self._sanitize_error_text(str(exc))}"],
                start_time,
            )

    def compile_wasm(self, output_dir: str) -> str:
        """
        Compiles the Rego guardrail into a portable, high-speed policy.wasm binary.

        Builds from the policy parent directory using a relative Rego path so no
        local workstation paths are ever embedded inside `policy.wasm` or the
        tarball manifest.
        """
        output_abs = os.path.abspath(output_dir)
        os.makedirs(output_abs, exist_ok=True)
        bundle_tar = os.path.join(output_abs, "guardrails_bundle.tar.gz")
        wasm_file = os.path.join(output_abs, "policy.wasm")

        rego_dir = os.path.dirname(self.rego_file_path)
        build_cwd = os.path.dirname(rego_dir)
        rego_rel = os.path.relpath(self.rego_file_path, build_cwd)

        cmd = [
            "opa",
            "build",
            "-t",
            "wasm",
            "-e",
            "enterprise/firewall/guardrails/allow",
            "-e",
            "enterprise/firewall/guardrails/deny",
            "-e",
            "enterprise/firewall/guardrails/emergency_override",
            "-o",
            bundle_tar,
            rego_rel,
        ]

        subprocess.run(cmd, cwd=build_cwd, check=True, capture_output=True, timeout=30)

        # Extract policy.wasm from the bundle
        extract_cmd = ["tar", "-xzf", bundle_tar, "-C", output_abs, "/policy.wasm"]
        try:
            subprocess.run(extract_cmd, check=True, capture_output=True, timeout=15)
        except subprocess.CalledProcessError:
            subprocess.run(
                ["tar", "-xzf", bundle_tar, "-C", output_abs, "policy.wasm"],
                check=True,
                capture_output=True,
                timeout=15,
            )

        return wasm_file
