# CryptoAssure Agent

**Evidence-grounded AI agent & deterministic verifier for cryptographic assurance, CWE classification, and ATT&CK threat hunting.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Evidence](https://img.shields.io/badge/evidence-SHA--256%20chain-1E664E?style=flat-square)](#architecture)
[![Outputs](https://img.shields.io/badge/outputs-SARIF%20%7C%20HTML%20%7C%20MD-C0482C?style=flat-square)](#quick-start)

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/architecture-light.png">
  <img alt="CryptoAssure Agent Architecture" src="docs/architecture-light.png" width="100%">
</picture>

## Key Ideas

- **Proof over heuristics** — clones PRNG states (`MT19937`, `LCG`, `java.util.Random`, clock seeds) and recovers ECDSA keys (`d·G = Q`) on nonce reuse instead of relying on static guesses.
- **Zero-trust tool bus** — every pipeline and LLM action passes through `PolicyGuard`, fixed-schema `ToolRegistry` (no generic shell), and `Secret Redactor` (`CR-06`).
- **Tamper-evident release gate** — every observation is hash-chained in `EvidenceStore` (SHA-256), cross-checked by `Fusion Verifier`, and gated as `PASS` / `CONDITIONAL` / `FAIL`.

## Quick Start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,static]"

./t3 lab up                           # start local crypto lab
./t3 scan -t cryptovault-flawed       # run 10-step assurance workflow
./t3 runs verify <run_id>             # verify SHA-256 evidence chain
./t3 web                              # open dashboard (127.0.0.1:8000)
```

## Roadmap

- **`v0.1`** — Core pipeline, RNG/ECDSA provers, hash-chained `EvidenceStore`, SARIF, lab testbed, LLM agent loop *(in progress)*
- **`v0.5`** — Enforced `PolicyGuard` & `CR-06` redaction, closed-loop patch + re-test, benchmarks `E1–E8`
- **`v1.0`** — GitHub Action, multi-language SAST (Go/Java/Rust/TS), CycloneDX CBOM, signed attestations
- **`v1.5`** — Cloud KMS/Vault connectors, eBPF runtime telemetry, streaming ATT&CK hunting
- **`v2.0`** — Post-quantum readiness (NIST FIPS 203–205), multi-agent verification, compliance autopilot

Full visual roadmap → **[docs/ROADMAP.md](docs/ROADMAP.md)**
