# CryptoAssure Agent — Product Roadmap

Long-term evolution plan for [tk1ll3r/cryptoassure-agent](https://github.com/tk1ll3r/cryptoassure-agent): from an evidence-grounded pre-production crypto verifier (`v0.1`) to an autonomous, post-quantum-ready cryptographic assurance platform (`v2.0`).

---

## 1. Product Evolution (`v0.1` → `v2.0`)

```mermaid
flowchart LR
    subgraph H0["v0.1 — Foundation Core (In Progress)"]
        H0A["10-Step Deterministic Pipeline & ToolRegistry"]
        H0B["Static Python/C++, Dynamic DT-* & RNG Predictors"]
        H0C["SHA-256 EvidenceStore, SARIF & Release Gate"]
        H0D["Lab: CryptoVault (M01-M13), ProductSim, KMS, TLS"]
    end

    subgraph H1["v0.5 — Guardrailed Agent"]
        H1A["Autonomous Agent Loop (Multi-LLM + Local Ollama)"]
        H1B["Enforced PolicyGuard, CR-06 Redactor & Prompt Guard"]
        H1C["CVE/KEV Enrichment & ATT&CK Threat Hunting"]
        H1D["Closed-Loop Patch + Deterministic Re-Test & Eval E1-E8"]
    end

    subgraph H2["v1.0 — DevSecOps & CBOM"]
        H2A["GitHub Action, GitLab CI & PR Gate Bot"]
        H2B["Multi-Lang SAST/Taint: Go, Java, Rust, JS/TS"]
        H2C["CycloneDX 1.6 CBOM (Crypto Bill of Materials)"]
        H2D["Signed Release Attestations (SLSA / in-toto)"]
    end

    subgraph H3["v1.5 — Runtime & Cloud KMS"]
        H3A["AWS KMS, GCP KMS, Azure Key Vault & Vault Connectors"]
        H3B["eBPF / Sidecar Passive Runtime Crypto Telemetry"]
        H3C["Streaming SIEM/SOAR Threat Hunting (ATT&CK)"]
        H3D["Advanced Provers: Biased ECDSA (HNP), Padding/RSA"]
    end

    subgraph H4["v2.0 — PQC & Multi-Agent Platform"]
        H4A["Post-Quantum Readiness (NIST FIPS 203/204/205 & HNDL)"]
        H4B["Multi-Agent Swarm (Discovery, Prover, Fixer, Verifier)"]
        H4C["Compliance Autopilot (NIST 800-57, FIPS 140-3, PCI 4.0)"]
        H4D["Org Posture Dashboard & Open Detector Marketplace"]
    end

    H0 --> H1 --> H2 --> H3 --> H4
```

---

## 2. Closed-Loop Assurance & Auto-Remediation (`v0.5` → `v1.0`)

```mermaid
sequenceDiagram
    autonumber
    participant CI as Dev / CI-CD
    participant POL as PolicyGuard & Redactor
    participant AG as CryptoAssure Agent
    participant TOOL as Deterministic Tools & Provers
    participant LED as EvidenceStore (Hash-Chain)
    participant REV as Security Reviewer (HITL)

    CI->>POL: Trigger scan (target profile, commit SHA, budget)
    POL->>AG: Authorized scoped session (read-only default)

    AG->>TOOL: Inventory SBOM/CBOM + SAST + Secret Scan
    TOOL->>LED: Append hash-chained records (E0001..E000N)
    TOOL-->>POL: Raw outputs (may contain key material)
    POL-->>AG: Redacted & spotlighted llm_view (CR-06)

    AG->>TOOL: Run targeted Dynamic Tests & RNG/ECDSA Provers
    TOOL->>LED: Append mathematical PoC (e.g. d*G == Q)
    TOOL-->>AG: Confirmed findings + Evidence IDs

    AG->>AG: Fuse static + dynamic + CVE/ATT&CK evidence
    AG->>TOOL: Apply minimal patch in sandbox worktree & re-test DT-*
    TOOL->>LED: Append deterministic re-test PASS record

    AG->>LED: Evaluate Release Gate & verify hash-chain
    LED-->>REV: Finding + PoC + Diff + Re-test Proof
    REV->>LED: Approve remediation & sign release decision
    LED-->>CI: Emit SARIF + Signed Attestation (PASS)
```

---

## 3. Finding & Release Gate State Machine

```mermaid
stateDiagram-v2
    [*] --> Detected: Static / Secret / Telemetry Hit
    Detected --> Suppressed_NonProd: Context is test_code or demo
    Detected --> Proving: Dynamic Test or RNG Prover Triggered
    Detected --> Needs_Review: Static-only (Medium / Low Confidence)

    Proving --> Confirmed_Proof: PoC Succeeded (Hash-Chained)
    Proving --> Unconfirmed: Decisive Dynamic Test Passed

    Confirmed_Proof --> Patch_Proposed: Fixer Agent Generates Minimal Diff
    Patch_Proposed --> Retest_Running: Linked DT-* Regression Suite
    Retest_Running --> Verified_Fixed: Regression PASS
    Retest_Running --> Patch_Proposed: Regression Failed (Retry in Budget)
    Confirmed_Proof --> Risk_Waived: Time-Bound Waiver Approved

    Suppressed_NonProd --> Gate_Conditional
    Needs_Review --> Gate_Conditional
    Unconfirmed --> Gate_Conditional
    Confirmed_Proof --> Gate_Fail
    Risk_Waived --> Gate_Pass
    Verified_Fixed --> Gate_Pass

    Gate_Fail --> [*]: Block Release
    Gate_Conditional --> [*]: Hold for HITL Approval
    Gate_Pass --> Attested_Release: Sign SLSA / in-toto Attestation
    Attested_Release --> [*]
```

---

## 4. Capability Maturity Matrix

| Pillar | `v0.1` (Current) | `v0.5` (Guardrailed) | `v1.0` (DevSecOps) | `v1.5` (Runtime & KMS) | `v2.0` (PQC & Platform) |
|---|---|---|---|---|---|
| **Static & Inventory** | Semgrep Py/C++, Secrets, SBOM | CWE rationale + CVE/KEV applicability | Go, Java, Rust, TS + Taint + **CBOM** | Binary/container crypto inspection | Full PQC & HNDL exposure graph |
| **Dynamic & Provers** | `DT-*` suite, MT19937, LCG, Java seed, ECDSA | Adaptive agent test selection | Ephemeral PR dynamic probing | eBPF passive telemetry + HNP/lattice | Hybrid PQC handshake & KAT tests |
| **Threat Hunting** | CloudTrail/KMS normalization | ATT&CK analytics on KMS/app logs | Multi-source OTel/JSON log parsers | Real-time AWS/GCP/Vault/SIEM hunt | Automated SOAR rotate/revoke |
| **Policy & Safety** | Unconstrained hooks (`AllowAll`) | **Deny-by-default**, CR-06 Redactor, HITL | Policy-as-Code (OPA/Rego), RBAC | Air-gapped local LLM deployment | Multi-tenant enterprise governance |
| **Gate & Outputs** | Deterministic Gate, SARIF, HTML/MD, Re-test | Sandbox patch + re-test + `E1–E8` | GitHub Action, PR Bot, **Signed Attestations** | Continuous drift re-verification | Compliance Autopilot (NIST/FIPS/PCI) |
