<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/hero-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/hero-light.png">
  <img alt="CryptoAssure Agent" src="docs/hero-light.png" width="100%">
</picture>

<br/>

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-2F3138?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/Pytest-71%20passed-3E7B58?style=flat-square)](#quick-start)
[![Accounts](https://img.shields.io/badge/Accounts-Claude%20%C2%B7%20GPT%20%C2%B7%20Gemini-2F3138?style=flat-square)](#providers--account-login)
[![Evidence](https://img.shields.io/badge/Evidence-SHA--256%20chain-526FE8?style=flat-square)](#architecture)
[![Outputs](https://img.shields.io/badge/Outputs-SARIF%20%7C%20HTML%20%7C%20MD-2F3138?style=flat-square)](#quick-start)

[Studio](#cryptoassure-studio) · [Core Principles](#core-principles) · [Architecture](#architecture) · [Providers](#providers--account-login) · [Quick Start](#quick-start) · [Roadmap](#roadmap) · [Security](SECURITY.md)

</div>

---

## CryptoAssure Studio

A calm, zero-build local workbench (`./t3 web`) inspired by **DeepSeek** and **macOS** — featuring instant per-turn model switching (`⌘K`), **live local folder sync** to audit any directory on your machine without copying files, active context optimization (`balanced` / `aggressive` / `verbatim` + 1-click `<ASSESSMENT_CHECKPOINT>` compaction), live SSE streaming, and an inline **SHA-256 Evidence Inspector**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/studio-preview-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/studio-preview-light.png">
  <img alt="CryptoAssure Studio — DeepSeek × macOS Workbench" src="docs/studio-preview-light.png" width="100%">
</picture>

<details>
<summary><b>Preview 3-pane Run Studio &amp; Local Machine Folder Sync</b></summary>
<br/>
<img alt="3-Pane Run Studio with Findings, Context Meter & SHA-256 Verification" src="docs/studio-run-dark.png" width="100%">
<br/><br/>
<img alt="Open and live-sync any local directory from your machine" src="docs/studio-folder-sync.png" width="100%">
</details>

---

## Core Principles

| Pillar | What CryptoAssure Does |
|---|---|
| **Proof over heuristics** | Clones PRNG states (`MT19937`, `LCG`, `java.util.Random`, clock seeds) and recovers ECDSA keys ($d \cdot G = Q$) on nonce reuse instead of relying on static guesses. |
| **DeepSeek-style harness** | Append-only `SessionLog`, Tier-1 `ToolResultPruner` (zero LLM cost, keeps `evidence_id` links), Tier-2 `PrefixCompactor` (preserves KV-cache), `DoomLoopDetector`, and `CoverageGateAdvisor`. |
| **Official account-login CLIs** | Run directly with your existing **Claude Pro/Max**, **ChatGPT Plus/Pro**, or **Google Gemini** account via sandboxed stdio MCP (`--tools ""` / read-only) — zero raw API keys required. |
| **Zero-trust CR-06 & SHA-256 gate** | Every tool call flows through `DenyByDefaultGuard` → fixed-schema `ToolRegistry` → `SecretRedactor (CR-06)` → hash-chained `EvidenceStore` → deterministic `PASS` / `CONDITIONAL` / `FAIL` gate. |

---

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/architecture-light.png">
  <img alt="CryptoAssure Agent Architecture" src="docs/architecture-light.png" width="100%">
</picture>

---

## Providers & Account-Login

Switch between official account CLIs and direct API/local models at any time via CLI (`-c`) or immediately before any prompt in Studio (`⌘K`):

| Track | Connection | Transport | Auth / Setup |
|---|---|---|---|
| **Account CLI** | `claude-account` | Official `claude` CLI + Stdio MCP | `claude auth login` *(Claude Pro / Max / Team)* |
| **Account CLI** | `gpt-account` | Official `codex` CLI + Stdio MCP | `codex login` *(ChatGPT Plus / Pro / Team)* |
| **Account CLI** | `gemini-account` | Official `gemini` CLI + Stdio MCP | `npm i -g @google/gemini-cli && gemini` |
| **Direct API** | `deepseek`, `openai`, `gemini`, `openrouter` | Pure `httpx` SSE *(DeepSeek `reasoning_content` preserved)* | Env var (`DEEPSEEK_API_KEY`, `OPENAI_API_KEY`, ...) |
| **Direct SDK / Local** | `anthropic`, `bedrock`, `vertex`, `ollama` | Anthropic SDK / Local OpenAI-Compat | Env var or local `ollama serve` |

---

## Quick Start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,static]"

# 1. Start the local crypto lab & verify connected accounts
./t3 lab up
./t3 llm check claude-account

# 2. Launch CryptoAssure Studio (localhost-only)
./t3 web --port 8765

# 3. Or run directly from CLI with CR-06 guardrails & verify the SHA-256 ledger
./t3 agent run -t productsim-flawed -c claude-account --policy constrained
./t3 runs verify <run_id>
```

> **Auditing your own service?** Run `./t3 targets init my-product --source /path/to/repo --base-url https://staging.example` and preview the zero-request dry-run plan with `./t3 scan -t my-product --plan`.

---

## Roadmap

| Release | Focus |
|---|---|
| **`v0.1`** | Core 10-step verifier, RNG/ECDSA provers, DeepSeek-style harness, Account-Login MCP bridges, CryptoAssure Studio, SHA-256 `EvidenceStore`, SARIF 2.1.0 *(current)* |
| **`v0.5`** | Closed-loop minimal patch + deterministic re-test, full `E1–E8` harness evaluation suite |
| **`v1.0`** | GitHub Action PR Gate, multi-language SAST (Go/Java/Rust/TS), CycloneDX 1.6 CBOM, SLSA attestations |
| **`v1.5`** | Cloud KMS/Vault connectors, passive eBPF runtime telemetry, streaming ATT&CK threat hunting |
| **`v2.0`** | Post-quantum readiness (NIST FIPS 203–205), multi-agent verification swarm, compliance autopilot |

Full visual diagrams & state machines → **[docs/ROADMAP.md](docs/ROADMAP.md)**
