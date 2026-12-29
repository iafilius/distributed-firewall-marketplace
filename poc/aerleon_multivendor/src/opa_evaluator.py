import json
import os
import subprocess
import time
from typing import Any, Dict, Optional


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

        # Fail-closed trust boundary: never trust auth_context supplied inside raw client payload
        sanitized_payload: Dict[str, Any] = {
            k: v for k, v in request_payload.items() if k != "auth_context"
        }
        if auth_context is not None:
            sanitized_payload["auth_context"] = dict(auth_context)

        input_json = json.dumps(sanitized_payload)

        cmd = [
            "opa",
            "eval",
            "-d",
            self.rego_file_path,
            "--stdin-input",
            "data.enterprise.firewall.guardrails",
        ]

        process = subprocess.run(
            cmd,
            input=input_json,
            text=True,
            capture_output=True,
        )

        eval_duration_ms = (time.perf_counter() - start_time) * 1000.0

        if process.returncode != 0:
            return {
                "allowed": False,
                "is_emergency": False,
                "violations": [f"OPA Execution Error: {process.stderr.strip()}"],
                "duration_ms": eval_duration_ms,
            }

        try:
            output = json.loads(process.stdout)
            result = output.get("result", [{}])[0].get("expressions", [{}])[0].get("value", {})

            allowed = bool(result.get("allow", False))
            denies = result.get("deny", [])
            emergency = bool(result.get("emergency_override", False))

            violations = list(denies) if isinstance(denies, (list, set)) else []
            effective_emergency = emergency and len(violations) == 0
            effective_allowed = (allowed or effective_emergency) and len(violations) == 0

            return {
                "allowed": effective_allowed,
                "is_emergency": effective_emergency,
                "violations": violations,
                "duration_ms": round(eval_duration_ms, 2),
            }
        except Exception as e:
            return {
                "allowed": False,
                "is_emergency": False,
                "violations": [f"Failed to parse OPA evaluation output: {str(e)}"],
                "duration_ms": eval_duration_ms,
            }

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

        subprocess.run(cmd, cwd=build_cwd, check=True, capture_output=True)

        # Extract policy.wasm from the bundle
        extract_cmd = ["tar", "-xzf", bundle_tar, "-C", output_abs, "/policy.wasm"]
        try:
            subprocess.run(extract_cmd, check=True, capture_output=True)
        except subprocess.CalledProcessError:
            subprocess.run(
                ["tar", "-xzf", bundle_tar, "-C", output_abs, "policy.wasm"],
                check=True,
                capture_output=True,
            )

        return wasm_file
