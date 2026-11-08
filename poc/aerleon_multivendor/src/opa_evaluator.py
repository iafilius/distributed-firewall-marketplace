import json
import subprocess
import os
import time
from typing import Dict, Any

class OpaGuardrailEvaluator:
    """
    Evaluates self-service access requests against Open Policy Agent (OPA)
    enterprise governance guardrails and compiles WebAssembly (.wasm) policy bundles.
    """
    def __init__(self, rego_file_path: str):
        self.rego_file_path = os.path.abspath(rego_file_path)
        if not os.path.exists(self.rego_file_path):
            raise FileNotFoundError(f"Rego guardrail file not found at: {self.rego_file_path}")

    def evaluate(self, request_payload: Dict[str, Any]) -> Dict[str, Any]:
        """
        Runs OPA evaluation on the input request payload against the Rego guardrail policy.
        """
        start_time = time.perf_counter()
        
        # OPA --stdin-input binds the JSON object directly to the 'input' document
        input_json = json.dumps(request_payload)
        
        cmd = [
            "opa", "eval",
            "-d", self.rego_file_path,
            "--stdin-input",
            "data.enterprise.firewall.guardrails"
        ]
        
        process = subprocess.run(
            cmd,
            input=input_json,
            text=True,
            capture_output=True
        )
        
        eval_duration_ms = (time.perf_counter() - start_time) * 1000.0

        if process.returncode != 0:
            return {
                "allowed": False,
                "is_emergency": False,
                "violations": [f"OPA Execution Error: {process.stderr.strip()}"],
                "duration_ms": eval_duration_ms
            }

        try:
            output = json.loads(process.stdout)
            result = output.get("result", [{}])[0].get("expressions", [{}])[0].get("value", {})
            
            allowed = result.get("allow", False)
            denies = result.get("deny", [])
            emergency = result.get("emergency_override", False)
            
            # Format violations if any
            violations = list(denies) if isinstance(denies, (list, set)) else []
            
            return {
                "allowed": allowed or emergency,
                "is_emergency": emergency,
                "violations": violations,
                "duration_ms": round(eval_duration_ms, 2)
            }
        except Exception as e:
            return {
                "allowed": False,
                "is_emergency": False,
                "violations": [f"Failed to parse OPA evaluation output: {str(e)}"],
                "duration_ms": eval_duration_ms
            }

    def compile_wasm(self, output_dir: str) -> str:
        """
        Compiles the Rego guardrail into a portable, high-speed policy.wasm binary.
        """
        os.makedirs(output_dir, exist_ok=True)
        bundle_tar = os.path.join(output_dir, "guardrails_bundle.tar.gz")
        wasm_file = os.path.join(output_dir, "policy.wasm")
        
        build_cwd = os.path.dirname(os.path.abspath(output_dir))
        rel_bundle = os.path.relpath(os.path.abspath(bundle_tar), build_cwd)
        rel_rego = os.path.relpath(os.path.abspath(self.rego_file_path), build_cwd)
        cmd = [
            "opa", "build",
            "-t", "wasm",
            "-e", "enterprise/firewall/guardrails/allow",
            "-e", "enterprise/firewall/guardrails/deny",
            "-o", rel_bundle,
            rel_rego
        ]
        
        subprocess.run(cmd, cwd=build_cwd, check=True, capture_output=True)
        
        # Extract policy.wasm from the bundle
        extract_cmd = ["tar", "-xzf", bundle_tar, "-C", output_dir, "/policy.wasm"]
        try:
            subprocess.run(extract_cmd, check=True, capture_output=True)
        except subprocess.CalledProcessError:
            subprocess.run(["tar", "-xzf", bundle_tar, "-C", output_dir, "policy.wasm"], check=True, capture_output=True)
            
        return wasm_file
