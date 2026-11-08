# High-Speed Governance: Compiling OPA Guardrails to WebAssembly (Wasm)

This document specifies the architecture, installation instructions, compilation pipeline, and runtime integration for evaluating **Open Policy Agent (OPA) Guardrails via WebAssembly (Wasm)** to achieve sub-millisecond (< 1ms) execution speeds in the **Distributed Firewall Marketplace** and **Backstage ("Developer Portal Marketplace") Portal**.

---

## 1. ⚡ Why WebAssembly (Wasm) Matters for Performance

![OPA WebAssembly In-Process Compilation and Sub-Millisecond Execution Pipeline](assets/opa_wasm_execution_pipeline.jpg)

In a high-velocity enterprise developer portal, speed and instant feedback are critical.

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        HTTP OPA DAEMON vs. IN-PROCESS WASM                             │
├────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                        │
│  Traditional Approach (Remote OPA HTTP Daemon):                                        │
│  [Backstage UI] ──(Network HTTP)──► [Node.js Backend] ──(Network HTTP)──► [OPA Daemon]│
│  Latency: ~25ms - 50ms per evaluation | Network serializations & failure modes.        │
│                                                                                        │
│  High-Speed Approach (Embedded OPA WebAssembly):                                       │
│  [Backstage UI / Node.js Engine] ──(In-Memory Direct Wasm Execution)──► [policy.wasm]  │
│  Latency: < 0.5ms (Sub-millisecond) | Zero network hops | Zero external dependencies.   │
│                                                                                        │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### Key Performance Benefits:
1. **Zero Network Latency (< 0.5ms Execution):** The policy runs inside the same process memory as Node.js / Go / Python or directly inside the developer's web browser.
2. **Instant As-You-Type Form Validation:** In Backstage ("Developer Portal Marketplace"), as a developer selects `ZONE_DEV_SANDBOX` and `ZONE_AZURE_PCI`, the in-browser Wasm engine evaluates the guardrail instantaneously and warns the user *before* they even click Submit.
3. **High-Throughput CI/CD Pipelines:** When reconciling thousands of rules across Dell Enterprise SONiC and firewalls, Wasm evaluates tens of thousands of decisions per second with minimal CPU overhead.

---

## 2. 🛠️ How to Compile OPA Rego Guardrails to Wasm

### Step 1: Write the Rego Guardrail Policy
```rego
# guardrails/network_guardrails.rego
package enterprise.firewall.guardrails

import rego.v1

default allow = false

# Guardrail 1: Environment Isolation
deny contains msg if {
    input.consumer_zone == "ZONE_DEV_SANDBOX"
    input.provider_zone in ["ZONE_AZURE_PCI", "ZONE_AWS_PROD", "ZONE_ONPREM_SAP_DC"]
    msg := sprintf("ENVIRONMENT_ISOLATION_VIOLATION: Sandbox cannot connect to '%v'", [input.provider_zone])
}

# Guardrail 2: Ban Cleartext
deny contains msg if {
    input.port in [80, 23, 21]
    msg := sprintf("CLEARTEXT_PROTOCOL_FORBIDDEN: Port %v is prohibited.", [input.port])
}

# Allow rule
allow if {
    count(deny) == 0
}
```

### Step 2: Build the WebAssembly Binary
Compile the `.rego` file into an optimized `policy.wasm` binary targeting the `allow` and `deny` entrypoints:

```bash
# Compile to WebAssembly bundle
opa build -t wasm \
    -e enterprise/firewall/guardrails/allow \
    -e enterprise/firewall/guardrails/deny \
    guardrails/network_guardrails.rego

# Extract the compiled policy.wasm
tar -xzf bundle.tar.gz /policy.wasm
```

The resulting `policy.wasm` file is typically **< 150 KB**, self-contained, and portable across all operating systems and runtimes.

---

## 3. 📦 Installing & Running OPA Wasm across Runtimes

![In-Browser OPA WebAssembly Validation and 100% Policy Symmetry](assets/wasm_in_browser_validation.jpg)

### A. Inside Spotify Backstage ("Developer Portal Marketplace") / Node.js Backend

Install the official OPA Wasm SDK for JavaScript / TypeScript:
```bash
npm install @open-policy-agent/opa-wasm
```

#### Node.js / Backstage Implementation:
```typescript
import { loadPolicy } from '@open-policy-agent/opa-wasm';
import * as fs from 'fs';

// 1. Load the WebAssembly bytecode into memory once at startup
const wasmBuffer = fs.readFileSync('./dist/policy.wasm');
const policy = await loadPolicy(wasmBuffer);

// 2. High-speed in-memory evaluation (< 0.5ms)
export function evaluateAccessRequest(request: AccessRequest) {
  // Pass JSON input directly into Wasm memory
  const result = policy.evaluate(request);

  const isAllowed = result[0]?.result?.allow ?? false;
  const violations = result[0]?.result?.deny ?? [];

  return { isAllowed, violations };
}
```

---

### B. In-Browser Live Validation (Client-Side React Plugin)

In Backstage frontend plugins, `policy.wasm` can be loaded directly in the browser using standard WebAssembly APIs:

```typescript
// Inside Backstage React Request Form Component
import React, { useState, useEffect } from 'react';
import { loadPolicy } from '@open-policy-agent/opa-wasm';

export const ConnectivityRequestForm = () => {
  const [policyEngine, setPolicyEngine] = useState<any>(null);
  const [violations, setViolations] = useState<string[]>([]);

  useEffect(() => {
    // Fetch and instantiate policy.wasm in browser memory
    fetch('/api/firewall-marketplace/policy.wasm')
      .then(res => res.arrayBuffer())
      .then(bytes => loadPolicy(bytes))
      .then(loaded => setPolicyEngine(loaded));
  }, []);

  const handleZoneChange = (consumerZone: string, providerZone: string, port: number) => {
    if (!policyEngine) return;

    // Instant (< 1ms) client-side guardrail check
    const evalResult = policyEngine.evaluate({
      consumer_zone: consumerZone,
      provider_zone: providerZone,
      port: port
    });

    setViolations(evalResult[0]?.result?.deny || []);
  };

  return (
    <div>
      {/* Real-time warning alert rendered as user types */}
      {violations.length > 0 && (
        <div className="alert-box-warning">
          ⚠️ <b>Guardrail Violation:</b> {violations.join(', ')}
        </div>
      )}
    </div>
  );
};
```

---

### C. Inside Go / Python High-Performance Backend Services

#### For Python (Microservices / Reconcilers):
```bash
pip install wasmtime
```
```python
from wasmtime import Store, Module, Instance
# Directly execute compiled policy.wasm with near-native C-level speeds
```

#### For Go (Universal Connectivity Orchestrator):
```bash
go get github.com/tetratelabs/wazero
# Zero-dependency, pure Go WebAssembly runtime (Apache 2.0)
```

---

## 4. 📊 Performance Benchmark Comparison

| Metric | OPA via Remote HTTP Daemon | OPA via WebAssembly (Wasm) | Improvement |
| :--- | :---: | :---: | :---: |
| **Evaluation Latency** | 15ms – 45ms | **0.2ms – 0.5ms** | 🚀 **~50x - 100x Faster** |
| **Throughput (ops/sec)** | ~1,200 req/sec | **~45,000 req/sec** | 🚀 **~35x Higher Throughput** |
| **Network Failure Modes** | Connection timeouts, socket drops | **None (In-Process Memory)** | 🛡️ **100% Deterministic** |
| **Browser Execution** | Requires network backend call | **Runs client-side in browser** | 💡 **Instant As-You-Type UX** |

---

## 5. 🏗️ CI/CD Build Pipeline for Guardrail Wasm Bundles

Whenever security engineers update `guardrails/*.rego` in Git:
1. **GitHub / GitLab CI Action:** Runs `opa test` to verify unit tests on Rego rules.
2. **Compilation Step:** Executes `opa build -t wasm` to output `policy.wasm`.
3. **Artifact Publishing:** Publishes `policy.wasm` to internal npm / artifactory registry for consumption by Backstage and Orchestrator pods.
