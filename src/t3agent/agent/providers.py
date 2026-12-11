"""Multi-provider LLM connections for CryptoAssure Agent.

Supports two sanctioned tracks (zero secrets ever stored in configs/llm.yaml):
  1. Official Account-Login CLIs (no API key needed; bridged via CryptoAssure's stdio MCP Harness):
       - claude-account : Claude Pro/Max/Team via official `claude` CLI (`claude auth login`)
       - gpt-account    : ChatGPT Plus/Pro/Team via official `codex` CLI (`codex login`)
       - gemini-account : Google Account OAuth via official `gemini` CLI (`gemini`)
  2. Direct API & Local Backends:
       - Anthropic SDK  : anthropic, aws, bedrock, vertex, google-cloud, foundry
       - OpenAI-Compat  : deepseek (native reasoning_content), openai, gemini, openrouter, ollama, openai-compat
"""
from __future__ import annotations

import importlib
import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from t3agent.agent import llm_catalog as cat


@dataclass(frozen=True)
class ProviderKind:
    id: str
    label: str
    fields: tuple[str, ...]
    login: str
    transport: str = "anthropic"  # anthropic | openai_compat | cli_account
    models_api: bool = False
    server_fallback: bool = False
    model_prefix: str = ""
    extra: str | None = None
    needs: tuple[str, ...] = ()
    default_model: str = cat.DEFAULT_MODEL
    cli_binary: str = ""


PROVIDERS: dict[str, ProviderKind] = {p.id: p for p in [
    # ---- Track A: Official Account-Login CLI Bridges (zero API key)
    ProviderKind(
        "claude-account", "Claude Account (official `claude` CLI)", ("binary", "model"),
        "claude auth login   (Claude Pro/Max/Team account)",
        transport="cli_account", default_model="sonnet", cli_binary="claude",
    ),
    ProviderKind(
        "gpt-account", "ChatGPT / GPT Account (official `codex` CLI)", ("binary", "model"),
        "codex login   (ChatGPT Plus/Pro/Team account)",
        transport="cli_account", default_model="auto", cli_binary="codex",
    ),
    ProviderKind(
        "gemini-account", "Google Gemini Account (official `gemini` CLI)", ("binary", "model"),
        "npm i -g @google/gemini-cli && gemini   (sign in with Google Account)",
        transport="cli_account", default_model="gemini-2.5-pro", cli_binary="gemini",
    ),

    # ---- Track B1: OpenAI-Compatible & DeepSeek SSE Backends (pure httpx, zero extra SDK)
    ProviderKind(
        "deepseek", "DeepSeek API (Thinking + reasoning_content)", ("api_key_env", "base_url", "thinking_mode", "model"),
        "export DEEPSEEK_API_KEY=... in your own terminal",
        transport="openai_compat", models_api=True, default_model="deepseek-reasoner",
    ),
    ProviderKind(
        "openai", "OpenAI API (GPT-5 / GPT-4.1 / o4-mini)", ("api_key_env", "base_url", "model"),
        "export OPENAI_API_KEY=... in your own terminal",
        transport="openai_compat", models_api=True, default_model="gpt-5",
    ),
    ProviderKind(
        "gemini", "Google Gemini API (OpenAI-compat endpoint)", ("api_key_env", "base_url", "model"),
        "export GEMINI_API_KEY=... in your own terminal",
        transport="openai_compat", models_api=True, default_model="gemini-2.5-pro",
    ),
    ProviderKind(
        "openrouter", "OpenRouter (multi-model gateway)", ("api_key_env", "base_url", "model"),
        "export OPENROUTER_API_KEY=... in your own terminal",
        transport="openai_compat", models_api=True, default_model="deepseek/deepseek-r1",
    ),
    ProviderKind(
        "ollama", "Ollama Local LLM (air-gapped, zero data leaves host)", ("base_url", "model"),
        "ollama serve && ollama pull qwen3-coder:30b",
        transport="openai_compat", models_api=True, default_model="qwen3-coder:30b",
    ),
    ProviderKind(
        "openai-compat", "Custom OpenAI-Compatible Gateway (vLLM / LiteLLM / LM Studio)", ("base_url", "api_key_env", "thinking_mode", "model"),
        "set --base-url and optional --api-key-env",
        transport="openai_compat", models_api=True, default_model="deepseek-reasoner",
    ),

    # ---- Track B2: Anthropic SDK Platforms
    ProviderKind(
        "anthropic", "Claude API (Claude Console account)", ("profile", "api_key_env", "model"),
        "ant auth login   (or: export ANTHROPIC_API_KEY=... in your own terminal)",
        transport="anthropic", models_api=True, server_fallback=True,
    ),
    ProviderKind(
        "aws", "Claude Platform on AWS (AWS IAM / Marketplace billing)", ("region", "workspace_id", "aws_profile", "model"),
        "aws sso login --profile <aws_profile>   (or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY in your terminal)",
        transport="anthropic", models_api=True, extra="aws", needs=("boto3", "botocore"),
    ),
    ProviderKind(
        "bedrock", "Amazon Bedrock", ("region", "aws_profile", "model"),
        "aws sso login --profile <aws_profile>   (model access must be enabled in the Bedrock console)",
        transport="anthropic", model_prefix="anthropic.", extra="bedrock", needs=("boto3", "botocore"),
    ),
    ProviderKind(
        "vertex", "Google Cloud Vertex AI", ("project", "region", "model"),
        "gcloud auth application-default login   (Claude enabled in Vertex Model Garden)",
        transport="anthropic", extra="vertex", needs=("google.auth",),
    ),
    ProviderKind(
        "google-cloud", "Claude Models on Google Cloud (Anthropic managed)", ("project", "location", "workspace_id", "model"),
        "gcloud auth application-default login",
        transport="anthropic", models_api=True, server_fallback=True, extra="google-cloud", needs=("google.auth",),
    ),
    ProviderKind(
        "foundry", "Microsoft Foundry", ("resource", "api_key_env", "model"),
        "export ANTHROPIC_FOUNDRY_API_KEY=... in your own terminal (or the variable named by api_key_env)",
        transport="anthropic",
    ),
]}


@dataclass
class Connection:
    name: str
    provider: str
    settings: dict[str, Any] = field(default_factory=dict)

    @property
    def kind(self) -> ProviderKind:
        if self.provider not in PROVIDERS:
            raise ValueError(f"connection '{self.name}': unknown provider '{self.provider}' (known: {', '.join(PROVIDERS)})")
        return PROVIDERS[self.provider]

    def get(self, key: str, default: Any = None) -> Any:
        v = self.settings.get(key)
        return default if v in (None, "") else v


# ---------------------------------------------------------------- config file
HEADER = """# LLM connections for CryptoAssure Agent. Managed with `t3 llm connect / use / disconnect`.
# No secrets are ever stored here: account-login providers delegate auth to their official CLIs
# (`claude auth login`, `codex login`, `gemini`), and API providers store only env-var NAMES.
"""


def config_path() -> Path:
    from t3agent.core.config import get_settings

    return get_settings().root / "configs" / "llm.yaml"


def load_config() -> dict[str, Any]:
    p = config_path()
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) if p.exists() else None
    raw = raw or {}
    if not raw.get("connections"):
        raw["connections"] = {"anthropic": {"provider": "anthropic"}}
    from t3agent.core.config import get_settings

    llm = get_settings().llm
    d = raw.setdefault("default", {})
    d.setdefault("connection", next(iter(raw["connections"])))
    d.setdefault("model", llm.model)
    d.setdefault("effort", llm.effort)
    return raw


def save_config(cfg: dict[str, Any]) -> Path:
    p = config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(HEADER + yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return p


def connections(cfg: dict[str, Any] | None = None) -> list[Connection]:
    cfg = cfg or load_config()
    return [
        Connection(n, (v or {}).get("provider", "anthropic"), {k: x for k, x in (v or {}).items() if k != "provider"})
        for n, v in cfg["connections"].items()
    ]


def get_connection(name: str | None = None, cfg: dict[str, Any] | None = None) -> Connection:
    cfg = cfg or load_config()
    name = name or cfg["default"]["connection"]
    for c in connections(cfg):
        if c.name == name:
            return c
    raise KeyError(f"no LLM connection named '{name}' (see `t3 llm list`)")


# ---------------------------------------------------------------- credentials (local / official CLI status only)
def _anthropic_config_dir() -> Path:
    return Path(os.environ.get("ANTHROPIC_CONFIG_DIR") or Path.home() / ".config" / "anthropic")


def missing_modules(conn: Connection) -> list[str]:
    out = []
    for m in conn.kind.needs:
        try:
            importlib.import_module(m)
        except ImportError:
            out.append(m)
    return out


def _cli_binary(conn: Connection) -> str | None:
    wanted = conn.get("binary") or conn.kind.cli_binary
    return shutil.which(wanted) if wanted else None


def _check_cli_account(conn: Connection) -> tuple[bool, str]:
    k = conn.kind
    bin_path = _cli_binary(conn)
    if not bin_path:
        return False, f"'{k.cli_binary}' CLI not found in PATH — install & sign in: {k.login}"
    if k.id == "claude-account":
        try:
            r = subprocess.run([bin_path, "auth", "status"], capture_output=True, text=True, timeout=8)
            txt = (r.stdout or "").strip()
            # Claude prints JSON (sometimes with a trailing line)
            start, end = txt.find("{"), txt.rfind("}")
            if start != -1 and end > start:
                data = json.loads(txt[start : end + 1])
                if data.get("loggedIn"):
                    acct = data.get("email") or data.get("authMethod") or "account"
                    tier = data.get("subscriptionType") or data.get("planTier") or ""
                    return True, f"claude CLI logged in ({acct}{', ' + tier if tier else ''})"
                return False, "claude CLI not signed in: run `claude auth login`"
            if r.returncode == 0:
                return True, f"claude CLI ready ({bin_path})"
            return False, f"claude auth status failed: {(r.stderr or txt)[:160]}"
        except Exception as e:
            return False, f"could not query claude auth status: {e}"

    if k.id == "gpt-account":
        try:
            r = subprocess.run([bin_path, "login", "status"], capture_output=True, text=True, timeout=8)
            out = (r.stdout or r.stderr or "").strip()
            if r.returncode == 0 and "logged in" in out.lower():
                return True, f"codex CLI: {out}"
            return False, f"codex CLI not signed in ({out or 'no session'}): run `codex login`"
        except Exception as e:
            return False, f"could not query codex login status: {e}"

    if k.id == "gemini-account":
        # Check existence of official Gemini CLI credential file or Google ADC (never read token values)
        gem_dir = Path(os.environ.get("GEMINI_CLI_HOME") or Path.home() / ".gemini")
        if (gem_dir / "oauth_creds.json").exists():
            return True, f"gemini CLI Google OAuth account ({bin_path})"
        if os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"):
            return True, f"gemini CLI via env API key ({bin_path})"
        adc = Path(os.environ.get("GOOGLE_APPLICATION_CREDENTIALS") or Path.home() / ".config" / "gcloud" / "application_default_credentials.json")
        if adc.exists():
            return True, f"gemini CLI via Google ADC ({bin_path})"
        return False, "gemini CLI installed but not signed in: run `gemini` once to sign in with Google Account"
    return False, "unknown cli account provider"


def credential_status(conn: Connection) -> tuple[bool, str]:
    """(found, detail) from local state or official CLI status subcommands (never reads secret values)."""
    k = conn.kind
    miss = missing_modules(conn)
    if miss:
        return False, f"missing python package(s) {miss}: .venv/bin/pip install 'anthropic[{k.extra}]'"
    env = os.environ

    if k.transport == "cli_account":
        return _check_cli_account(conn)

    if k.transport == "openai_compat":
        from t3agent.agent.backends.openai_compat import DEFAULT_API_KEY_ENVS, resolve_base_url

        base = resolve_base_url(conn)
        if k.id == "ollama":
            return True, f"local Ollama endpoint ({base})"
        var = conn.get("api_key_env")
        if var is None:
            var = DEFAULT_API_KEY_ENVS.get(k.id, "")
        if not var:
            return True, f"open endpoint ({base}, no API key configured)"
        if env.get(var):
            return True, f"${var} set -> {base}"
        return False, f"${var} is not set in this shell ({k.login})"

    # Anthropic SDK providers
    if k.id == "anthropic":
        var = conn.get("api_key_env")
        if var:
            return (True, f"API key from ${var}") if env.get(var) else (False, f"${var} is not set in this shell")
        if env.get("ANTHROPIC_API_KEY"):
            return True, "ANTHROPIC_API_KEY (environment; overrides any ant sign-in)"
        if env.get("ANTHROPIC_AUTH_TOKEN"):
            return True, "ANTHROPIC_AUTH_TOKEN (environment)"
        if all(env.get(v) for v in ("ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_ORGANIZATION_ID")) and (env.get("ANTHROPIC_IDENTITY_TOKEN_FILE") or env.get("ANTHROPIC_IDENTITY_TOKEN")):
            return True, "workload identity federation (environment)"
        prof = conn.get("profile") or env.get("ANTHROPIC_PROFILE")
        cred_dir = _anthropic_config_dir() / "credentials"
        if prof:
            ok = (cred_dir / f"{prof}.json").exists()
            return ok, (f"ant profile '{prof}'" if ok else f"ant profile '{prof}' not found: run `ant auth login --profile {prof}`")
        found = sorted(p.stem for p in cred_dir.glob("*.json")) if cred_dir.is_dir() else []
        if found:
            return True, f"ant sign-in profile(s) {found} (the active one is used)"
        return False, "no credential: run `ant auth login`, or export ANTHROPIC_API_KEY in your own terminal"
    if k.id in ("aws", "bedrock"):
        region = conn.get("region") or env.get("AWS_REGION") or env.get("AWS_DEFAULT_REGION")
        if not region:
            return False, "no region: set region in the connection or AWS_REGION"
        if k.id == "aws" and not (conn.get("workspace_id") or env.get("ANTHROPIC_AWS_WORKSPACE_ID")):
            return False, "no workspace_id (or ANTHROPIC_AWS_WORKSPACE_ID)"
        if env.get("AWS_ACCESS_KEY_ID") or env.get("AWS_BEARER_TOKEN_BEDROCK"):
            return True, f"AWS credentials from environment, region {region}"
        prof = conn.get("aws_profile") or env.get("AWS_PROFILE") or "default"
        aws = Path(env.get("AWS_CONFIG_FILE") or Path.home() / ".aws" / "config")
        creds = Path(env.get("AWS_SHARED_CREDENTIALS_FILE") or Path.home() / ".aws" / "credentials")
        text = "".join(p.read_text(encoding="utf-8", errors="ignore") for p in (aws, creds) if p.exists())
        if f"[{prof}]" in text or f"[profile {prof}]" in text:
            return True, f"AWS profile '{prof}', region {region} (sign-in freshness is checked on first request)"
        return False, f"AWS profile '{prof}' not found: run `aws configure sso` / `aws sso login --profile {prof}`"
    if k.id in ("vertex", "google-cloud"):
        if not conn.get("project") and not env.get("ANTHROPIC_VERTEX_PROJECT_ID") and not env.get("GOOGLE_CLOUD_PROJECT"):
            return False, "no project: set project in the connection"
        adc = env.get("GOOGLE_APPLICATION_CREDENTIALS") or str(Path.home() / ".config" / "gcloud" / "application_default_credentials.json")
        return (True, "Google application-default credentials") if Path(adc).exists() else (False, "no ADC: run `gcloud auth application-default login`")
    if k.id == "foundry":
        var = conn.get("api_key_env", "ANTHROPIC_FOUNDRY_API_KEY")
        if not (conn.get("resource") or env.get("ANTHROPIC_FOUNDRY_RESOURCE") or env.get("ANTHROPIC_FOUNDRY_BASE_URL")):
            return False, "no resource: set resource in the connection"
        return (True, f"API key from ${var}") if env.get(var) else (False, f"${var} is not set in this shell")
    return False, "unknown provider"


# ---------------------------------------------------------------- clients & model listing
def api_model_id(conn: Connection, model: str) -> str:
    m = cat.canonical_id(model)
    return conn.kind.model_prefix + m if conn.kind.model_prefix and not model.startswith(conn.kind.model_prefix) else model


def build_client(conn: Connection, *, fallback_middleware: list[dict[str, Any]] | None = None, timeout: float | None = None):
    """An Anthropic SDK client for Anthropic-transport connections."""
    import anthropic

    kw: dict[str, Any] = {"max_retries": 3}
    if timeout:
        kw["timeout"] = timeout
    if fallback_middleware:
        kw["middleware"] = [anthropic.BetaRefusalFallbackMiddleware(fallback_middleware)]
    k = conn.kind.id
    env = os.environ
    if k == "anthropic":
        if conn.get("api_key_env"):
            return anthropic.Anthropic(api_key=env[conn.get("api_key_env")], **kw)
        if conn.get("profile"):
            return anthropic.Anthropic(profile=conn.get("profile"), **kw)
        return anthropic.Anthropic(**kw)
    if k == "aws":
        return anthropic.AnthropicAWS(aws_region=conn.get("region"), workspace_id=conn.get("workspace_id"), aws_profile=conn.get("aws_profile"), **kw)
    if k == "bedrock":
        return anthropic.AnthropicBedrockMantle(aws_region=conn.get("region") or env.get("AWS_REGION"), aws_profile=conn.get("aws_profile"), **kw)
    if k == "vertex":
        return anthropic.AnthropicVertex(project_id=conn.get("project") or env.get("ANTHROPIC_VERTEX_PROJECT_ID"), region=conn.get("region", "global"), **kw)
    if k == "google-cloud":
        return anthropic.AnthropicGoogleCloud(project=conn.get("project"), location=conn.get("location"), workspace_id=conn.get("workspace_id"), **kw)
    if k == "foundry":
        return anthropic.AnthropicFoundry(resource=conn.get("resource"), api_key=env.get(conn.get("api_key_env", "ANTHROPIC_FOUNDRY_API_KEY")), **kw)
    raise ValueError(k)


def _family_for_provider(provider: str) -> set[str]:
    return {
        "claude-account": {"anthropic"},
        "gpt-account": {"openai"},
        "gemini-account": {"gemini"},
        "deepseek": {"deepseek"},
        "openai": {"openai"},
        "gemini": {"gemini"},
        "ollama": {"local"},
        "openrouter": {"anthropic", "openai", "gemini", "deepseek"},
        "openai-compat": {"deepseek", "openai", "gemini", "local"},
    }.get(provider, {"anthropic"})


def catalog_models(conn: Connection) -> list[dict[str, Any]]:
    fams = _family_for_provider(conn.provider)
    out = []
    for m in cat.MODELS:
        if m.provider_family not in fams:
            continue
        if conn.provider == "bedrock" and not m.bedrock:
            continue
        out.append({
            "id": m.id,
            "api_id": api_model_id(conn, m.id),
            "name": m.name,
            "input": m.input,
            "output": m.output,
            "cache_read": m.cache_read,
            "efforts": list(m.efforts),
            "context": m.context_window,
            "note": m.note,
            "source": "catalog",
        })
    return out


def list_models(conn: Connection, online: bool = True) -> list[dict[str, Any]]:
    """Models the connection can use. Online GET /models where supported, else the catalog."""
    if not (online and conn.kind.models_api):
        return catalog_models(conn)
    if conn.kind.transport == "openai_compat":
        from t3agent.agent.backends.openai_compat import OpenAICompatBackend

        return OpenAICompatBackend(conn, conn.kind.default_model).list_models()
    client = build_client(conn, timeout=30)
    rows = []
    for m in client.models.list():
        mi = cat.info(m.id)
        rows.append({
            "id": m.id,
            "api_id": m.id,
            "name": getattr(m, "display_name", m.id),
            "input": mi.input if mi else None,
            "output": mi.output if mi else None,
            "cache_read": mi.cache_read if mi else None,
            "efforts": list(mi.efforts) if mi else [],
            "note": (mi.note if mi else "not in t3agent's price list"),
            "context": getattr(m, "max_input_tokens", None),
            "max_output": getattr(m, "max_tokens", None),
            "source": "models api",
        })
    return rows
