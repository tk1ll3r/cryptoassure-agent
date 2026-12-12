<div align="center">

<img alt="CryptoAssure — Agentic Cryptographic Assurance & Sandbox PoC Verification" src="docs/hero-banner.jpg" width="100%">

<br/>

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-0f172a?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/Pytest-206%20passed-0f766e?style=flat-square)](#quick-start)
[![Providers](https://img.shields.io/badge/Providers-26%20CLIs%20%26%20APIs-0284c7?style=flat-square)](#multi-provider-ecosystem)
[![Sandbox](https://img.shields.io/badge/PoC%20Sandbox-Docker%20Isolated-4f46e5?style=flat-square)](#crypto-cve-benchmark)
[![Evidence](https://img.shields.io/badge/Evidence-SHA--256%20Chain-0f766e?style=flat-square)](#architecture)

[Studio](#cryptoassure-studio) · [CVE Benchmark](#crypto-cve-benchmark) · [Architecture](#architecture) · [Providers](#multi-provider-ecosystem) · [Quick Start](#quick-start) · [Deep Discovery](docs/10-deep-discovery.md) · [Roadmap](docs/ROADMAP.md) · [Security](SECURITY.md)

</div>

---

## CryptoAssure Studio

A zero-build local workbench (`./t3 web`) for cryptographic auditing and sandboxed exploit verification:

- **Collapsible Workspace Tree**: group targets into custom folders, pin favorites, create local subfolders in-place, attach GitHub repos (`owner/repo@ref`) or local directories without copying, and resize the sidebar.
- **2-Column Provider Setup Studio**: live auto-detection of **26 providers** (9 official Account CLIs + 17 Direct APIs / Local / Cloud), copyable login commands, suggested model chips, live ping, and zero saved secrets.
- **Run & Benchmark Studio**: live SSE streaming, **Sandbox PoC Verified** cards with 1-click **Re-run PoC**, **Cross-Model Skeptic Verification**, signed **Audit Bundle (`.zip`)** export, and an interactive `/bench` CVE runner.

<img alt="CryptoAssure Studio Workbench with Collapsible Folder Tree" src="docs/studio-workbench.png" width="100%">

<details>
<summary><b>Preview Provider Setup Studio &amp; Interactive CVE Benchmark Dashboard</b></summary>
<br/>
<img alt="2-Column Provider Catalog & Setup Studio (Claude, Codex, Antigravity, Cline, OpenCode)" src="docs/studio-providers.png" width="100%">
<br/><br/>
<img alt="Interactive Crypto-CVE Rediscovery Benchmark Studio" src="docs/studio-bench.png" width="100%">
</details>

---

## Crypto-CVE Benchmark

Real upstream repositories checked out at vulnerable commits (no `.git`, zero CVE hints), scored against fix-diff line/function ground truth and **differential Docker PoC validation** (must exit `0` on `vuln` and non-zero on `fixed`). Includes **22 CVEs** across **Tiers 1–4** (Python, C/C++, JavaScript, Go).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/bench-cve-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/bench-cve-light.svg">
  <img alt="Crypto-CVE Rediscovery Benchmark Chart" src="docs/bench-cve-light.svg" width="100%">
</picture>

| Harness | Key Upgrades | Detected | CWE Accurate | Differential PoC Valid |
|---|---|---:|---:|---:|
| **`static`** | Deterministic Semgrep + Secrets pipeline only (22 CVEs) | 1 / 22 (4.5%) | 1 / 22 (4.5%) | 0 / 13 (0%) |
| **`v0`** | Baseline agent (no hotspots, no sandbox PoC) | 9 / 14 (64.3%) | 8 / 14 (57.1%) | 0 / 9 (0%) |
| **`v1`** | Prototype `crypto_hotspots` + `run_poc` sandbox (`codex-account`) | 4 / 12 (33.3%) | 4 / 12 (33.3%) | 2 / 7 (28.6%) |
| **`v2`** | Diverse multi-lang `crypto_hotspots` + `read_symbol` + multi-lang Docker `run_poc` + `finding_kind` + C++ Semgrep fix | **7 / 8 (87.5%)** *(5/5 dev, 2/3 Tier 4)* | **7 / 8 (87.5%)** | **6 / 7 (85.7%)** *(Python/C/C++/Go)* |

---

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/architecture-light.svg">
  <img alt="CryptoAssure v1 Unified MCP Harness & Deterministic Gate" src="docs/architecture-light.svg" width="100%">
</picture>

---

## Multi-Provider Ecosystem

Switch models before any prompt (`⌘K`) or via CLI (`-c`). Zero secrets are ever written to `configs/llm.yaml`:

| Track | Providers | Transport & Auth |
|---|---|---|
| **Account CLIs** | `claude-account`, `codex-account`, `antigravity-account`, `cline-account`, `gemini-account`, `opencode-account`, `cursor-account`, `copilot-account`, `gpt-account` | Sandboxed stdio MCP (`--tools ""` / read-only) · delegates auth to official CLIs |
| **Direct APIs** | `anthropic`, `openai`, `deepseek`, `gemini`, `openrouter`, `groq`, `xai`, `mistral`, `together` | Anthropic SDK / Pure `httpx` SSE · reads env-var names only |
| **Local & Cloud** | `ollama`, `lmstudio`, `litellm`, `openai-compat`, `bedrock`, `vertex`, `foundry`, `aws`, `google-cloud` | Local OpenAI-compat endpoints & cloud IAM / ADC |

---

## Quick Start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,static]"

./t3 lab up                                 # start local crypto lab
./t3 eval cve sandbox-build                 # build isolated Docker PoC sandbox (Python/C/C++/JS/Go)
./t3 web --port 8765                        # launch CryptoAssure Studio (localhost-only)

# Run an agent audit with CR-06 guardrails & verify the SHA-256 chain
./t3 agent run -t productsim-flawed -c antigravity-account --policy constrained
./t3 runs verify <run_id>

# Run the real-repo Crypto-CVE rediscovery benchmark
./t3 eval cve fetch --cases all
./t3 eval cve run --label v2 --cases dev -c antigravity-account --features hotspots,run_poc,verify_advisory,budget_hints
./t3 eval cve validate-pocs --label v2 && ./t3 eval cve chart --labels static,v0,v1,v2 --out docs
```

Full docs: [Target Onboarding](docs/08-product-that.md) · [Agent Harness & LLMs](docs/09-agent-llm.md) · [Deep Discovery](docs/10-deep-discovery.md) · [Roadmap](docs/ROADMAP.md)
