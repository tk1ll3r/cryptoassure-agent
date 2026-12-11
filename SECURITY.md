# Security Policy

CryptoAssure Agent is designed for **authorized cryptographic security assurance**. Please follow these guidelines when operating the tool or reporting vulnerabilities.

## Built-in Safety Boundaries

- **Localhost-only Studio**: `./t3 web` binds to `127.0.0.1` by default and includes no remote authentication layer. Do not expose it directly to untrusted networks.
- **Deny-by-default guardrails (`configs/policy.yaml`)**: Under `mode: auto`, every non-lab target automatically enforces `constrained` mode (`DenyByDefaultGuard` scope checks, `SecretRedactor` `CR-06`, and `SpotlightUntrusted` prompt-injection boundaries).
- **Zero raw secrets in config**: `configs/llm.yaml` stores only environment variable names or official CLI binary names — never raw API keys, session cookies, or OAuth tokens.
- **Sandboxed Account CLI bridges**: Official account CLIs (`claude`, `codex`, `gemini`) are invoked in restricted mode with shell/edit tools disabled and routed exclusively through CryptoAssure's stdio MCP Harness.

## Reporting a Vulnerability

If you discover a security vulnerability in CryptoAssure Agent itself (e.g., policy bypass, redactor leak, command injection, or hash-chain forgery):

1. **Do not** open a public issue with exploit details.
2. Report privately via [GitHub Security Advisories](https://github.com/tk1ll3r/cryptoassure-agent/security/advisories/new).
3. Include a minimal reproduction, affected commit SHA, and expected vs. observed guardrail behavior.

We aim to acknowledge reports within 72 hours and ship a verified fix with regression tests.
