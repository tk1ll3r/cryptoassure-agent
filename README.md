<div align="center">

# CryptoAssure Agent

**Evidence-Grounded Autonomous Cryptographic Assurance & Threat Hunting**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Evidence](https://img.shields.io/badge/evidence-SHA--256%20hash--chain-10B981?style=flat-square)](#architecture)
[![Standards](https://img.shields.io/badge/standards-CWE%204.x%20%7C%20MITRE%20ATT%26CK%20%7C%20NIST%20SP%20800--57-4F46E5?style=flat-square)](#core-capabilities)
[![Outputs](https://img.shields.io/badge/outputs-SARIF%20%7C%20HTML%20%7C%20Markdown-F59E0B?style=flat-square)](#quick-start)

*Key & Nonce Verification · Mathematical RNG Predictors · Cryptographic CWE Classification · ATT&CK Threat Hunting · Deterministic Release Gate*

</div>

---

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/architecture-light.png">
    <img alt="CryptoAssure Agent Architecture" src="docs/architecture-light.png" width="100%">
  </picture>
</p>

## Why CryptoAssure?

- **Proof over Heuristics:** Rather than relying on statistical randomness checks or static regexes alone, CryptoAssure **clones PRNG states** (`MT19937`, `LCG`, `java.util.Random`, clock-seeded PRNGs) and **recovers ECDSA private keys** (`d·G == Q`) when nonces repeat.
- **Tamper-Evident Evidence Grounding:** Every tool call and observation is appended to an immutable SHA-256 hash-chained ledger (`EvidenceStore`). Finding confidence is derived strictly from verified evidence—never from LLM self-assessment.
- **Zero-Trust Tool Execution Bus:** Both the 10-step deterministic pipeline and the LLM autonomous agent invoke fixed-schema tools (no generic shell) through `ToolRegistry.invoke()`, backed by `PolicyGuard`, secret redaction (`CR-06`), and prompt-injection spotlighting.

## Core Capabilities

| Pillar | Capabilities |
|---|---|
| **Static & Inventory** | Crypto-misuse Semgrep rules (Python, C/C++), hard-coded key & PEM scanner, SBOM extraction with PURLs |
| **Dynamic & Provers** | AEAD KAT/negative tests, sequential/concurrent/restart nonce uniqueness, ECDSA nonce reuse recovery, JWT bypass, TLS inspection, mathematical RNG predictors |
| **Telemetry & Intel** | KMS / CloudTrail log normalization mapped to MITRE ATT&CK (`SR-06`), CVE/NVD/KEV version applicability (`SR-05`) |
| **Fusion & Release Gate** | Deduplication, root-cause folding, static-vs-dynamic contradiction detection, deterministic `PASS` / `CONDITIONAL` / `FAIL` gate, deterministic re-test, SARIF & HTML/MD reports |
| **Built-in Lab Testbed** | `CryptoVault` (secure, flawed, mutations `M01–M13`), `ProductSim`, KMS mock, Canary, and TLS / Weak-TLS endpoints |

## Quick Start

```bash
# 1. Install
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,static]"

# 2. Start the local crypto lab
./t3 lab up

# 3. Preview the test plan (dry-run — sends zero requests)
./t3 scan -t cryptovault-flawed --plan

# 4. Run the 10-step assurance workflow
./t3 scan -t cryptovault-flawed

# 5. Verify hash-chain integrity of the run's evidence
./t3 runs verify <run_id>

# 6. Launch the local dashboard (127.0.0.1:8000)
./t3 web
```

## Roadmap

CryptoAssure is evolving from an evidence-grounded pre-production verifier into a full autonomous cryptographic assurance platform. See the full visual plan in **[docs/ROADMAP.md](docs/ROADMAP.md)**.

| Version | Milestone | Focus |
|---|---|---|
| **`v0.1`** | Foundation Core *(In Progress)* | 10-step pipeline, RNG/ECDSA provers, hash-chained `EvidenceStore`, SARIF, Lab testbed, LLM agent loop |
| **`v0.5`** | Guardrailed Autonomous Agent | Enforce `PolicyGuard` allowlists, CR-06 secret redaction, prompt spotlighting, closed-loop patch + re-test, benchmarks `E1–E8` |
| **`v1.0`** | DevSecOps & CBOM | GitHub Action & PR bot, multi-language SAST/taint (Go, Java, Rust, TS), CycloneDX 1.6 CBOM, signed SLSA/in-toto attestations |
| **`v1.5`** | Runtime & Cloud KMS | AWS/GCP/Azure/Vault KMS connectors, eBPF passive runtime crypto telemetry, streaming SIEM/ATT&CK hunting |
| **`v2.0`** | PQC & Multi-Agent Platform | Post-quantum migration readiness (NIST FIPS 203–205), multi-agent adversarial verification, compliance autopilot |

> **Security Note:** The current `v0.1` build ships with policy hooks in `unconstrained` mode for benchmark comparison (`E8`). Run strictly on `127.0.0.1` against authorized lab targets until `v0.5` enforces `deny_by_default` guardrails.
