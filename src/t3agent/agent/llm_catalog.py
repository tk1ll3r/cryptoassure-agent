"""Model catalog across all providers (Claude, GPT/Codex, Gemini, DeepSeek, OpenRouter, Ollama).

Tracks per-model pricing (USD per million tokens), context window sizes (used by the harness
compaction trigger), effort levels, and protocol capabilities (reasoning_content echo, adaptive
thinking, refusal fallbacks).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ALL_EFFORTS = ("low", "medium", "high", "xhigh", "max")


@dataclass(frozen=True)
class ModelInfo:
    id: str
    name: str
    input: float  # $/MTok, uncached input
    output: float  # $/MTok
    cache_read: float  # $/MTok
    efforts: tuple[str, ...] = ALL_EFFORTS
    thinking: str = "adaptive"  # adaptive | budget | deepseek | reasoning_effort | none
    server_fallback: bool = False  # Anthropic beta server-side-fallback-2026-07-01
    fallback_model: str | None = None
    bedrock: bool = True
    note: str = ""
    aliases: tuple[str, ...] = field(default_factory=tuple)
    provider_family: str = "anthropic"  # anthropic | openai | gemini | deepseek | local
    context_window: int = 200_000
    max_output: int = 64_000
    echo_reasoning_in_tool_loop: bool = False
    supports_reasoning_effort: bool = False


MODELS: list[ModelInfo] = [
    # ---- Anthropic / Claude
    ModelInfo("claude-opus-5-5", "Claude Opus 5.5", 4.0, 20.0, 0.20, server_fallback=True, fallback_model="claude-opus-4-8", note="default", context_window=200_000),
    ModelInfo("claude-sonnet-5-5", "Claude Sonnet 5.5", 2.0, 10.0, 0.10, server_fallback=True, fallback_model="claude-sonnet-5", context_window=200_000),
    ModelInfo("claude-haiku-5-5", "Claude Haiku 5.5", 0.10, 0.50, 0.01, note="$0.50/$2.50 above 100K prompt tokens; no refusal fallback", context_window=200_000),
    ModelInfo("claude-fable-5-2", "Claude Fable 5.2", 8.0, 40.0, 0.20, server_fallback=True, fallback_model="claude-opus-4-8", bedrock=False,
              note="most capable; needs 30-day data retention", context_window=200_000),
    ModelInfo("claude-opus-5", "Claude Opus 5", 5.0, 25.0, 0.50, server_fallback=True, fallback_model="claude-opus-4-8", context_window=200_000),
    ModelInfo("claude-sonnet-5", "Claude Sonnet 5", 2.0, 10.0, 0.20, context_window=200_000),
    ModelInfo("claude-opus-4-8", "Claude Opus 4.8", 5.0, 25.0, 0.50, context_window=200_000),
    ModelInfo("claude-opus-4-7", "Claude Opus 4.7", 5.0, 25.0, 0.50, context_window=200_000),
    ModelInfo("claude-opus-4-6", "Claude Opus 4.6", 5.0, 25.0, 0.50, efforts=("low", "medium", "high", "max"), context_window=200_000),
    ModelInfo("claude-sonnet-4-6", "Claude Sonnet 4.6", 3.0, 15.0, 0.30, efforts=("low", "medium", "high", "max"), context_window=200_000),
    ModelInfo("claude-haiku-4-5", "Claude Haiku 4.5", 1.0, 5.0, 0.10, efforts=(), thinking="budget", context_window=200_000),
    ModelInfo("sonnet", "Claude Sonnet (CLI alias)", 0.0, 0.0, 0.0, bedrock=False, note="account subscription (claude CLI)", provider_family="anthropic", context_window=200_000),
    ModelInfo("opus", "Claude Opus (CLI alias)", 0.0, 0.0, 0.0, bedrock=False, note="account subscription (claude CLI)", provider_family="anthropic", context_window=200_000),

    # ---- OpenAI / GPT (ChatGPT account via Codex CLI or OpenAI API)
    ModelInfo("gpt-6-luna", "GPT-6 Luna (Codex)", 0.0, 0.0, 0.0, efforts=("low", "medium", "high", "xhigh"), thinking="reasoning_effort",
              bedrock=False, note="ChatGPT account default (codex CLI)", provider_family="openai", context_window=400_000, max_output=64_000, supports_reasoning_effort=True),
    ModelInfo("gpt-5.3-codex", "GPT-5.3 Codex", 0.0, 0.0, 0.0, efforts=("low", "medium", "high", "xhigh"), thinking="reasoning_effort",
              bedrock=False, note="OpenAI Codex model", provider_family="openai", context_window=272_000, max_output=32_000, supports_reasoning_effort=True),
    ModelInfo("gpt-5.2-codex", "GPT-5.2 Codex", 0.0, 0.0, 0.0, efforts=("low", "medium", "high", "xhigh"), thinking="reasoning_effort",
              bedrock=False, note="ChatGPT account (codex CLI)", provider_family="openai", context_window=272_000, max_output=32_000, supports_reasoning_effort=True),
    ModelInfo("gpt-5", "GPT-5", 1.25, 10.0, 0.125, efforts=("low", "medium", "high"), thinking="reasoning_effort",
              bedrock=False, provider_family="openai", context_window=272_000, max_output=32_000, supports_reasoning_effort=True),
    ModelInfo("gpt-5-mini", "GPT-5 Mini", 0.25, 2.0, 0.025, efforts=("low", "medium", "high"), thinking="reasoning_effort",
              bedrock=False, provider_family="openai", context_window=272_000, max_output=32_000, supports_reasoning_effort=True),
    ModelInfo("gpt-4.1", "GPT-4.1", 2.0, 8.0, 0.50, efforts=(), thinking="none",
              bedrock=False, provider_family="openai", context_window=1_000_000, max_output=32_000),
    ModelInfo("o4-mini", "OpenAI o4-mini", 1.10, 4.40, 0.275, efforts=("low", "medium", "high"), thinking="reasoning_effort",
              bedrock=False, provider_family="openai", context_window=200_000, max_output=32_000, supports_reasoning_effort=True),

    # ---- Google Gemini (Google account via Gemini CLI or Gemini API)
    ModelInfo("gemini-2.5-pro", "Gemini 2.5 Pro", 1.25, 10.0, 0.31, efforts=("low", "medium", "high"), thinking="reasoning_effort",
              bedrock=False, note="Google account (gemini CLI) or Gemini API", provider_family="gemini", context_window=1_000_000, max_output=65_536, supports_reasoning_effort=True),
    ModelInfo("gemini-2.5-flash", "Gemini 2.5 Flash", 0.30, 2.50, 0.075, efforts=("low", "medium", "high"), thinking="reasoning_effort",
              bedrock=False, note="fast & low-cost", provider_family="gemini", context_window=1_000_000, max_output=65_536, supports_reasoning_effort=True),

    # ---- Google Antigravity CLI (`agy`)
    ModelInfo("gemini-4-neon-high", "Gemini 4 Neon (High)", 0.0, 0.0, 0.0, efforts=("low", "medium", "high", "xhigh"), thinking="adaptive",
              bedrock=False, note="Antigravity account (agy CLI)", provider_family="antigravity", context_window=1_000_000, max_output=65_536),
    ModelInfo("gemini-4-neon-xhigh", "Gemini 4 Neon (XHigh)", 0.0, 0.0, 0.0, efforts=("low", "medium", "high", "xhigh"), thinking="adaptive",
              bedrock=False, note="Antigravity deep reasoning (agy CLI)", provider_family="antigravity", context_window=1_000_000, max_output=65_536),
    ModelInfo("gemini-4-carbon-high", "Gemini 4 Carbon (High)", 0.0, 0.0, 0.0, efforts=("low", "medium", "high"), thinking="adaptive",
              bedrock=False, note="Antigravity balanced (agy CLI)", provider_family="antigravity", context_window=1_000_000, max_output=65_536),
    ModelInfo("gemini-4-hydrogen-high", "Gemini 4 Hydrogen (High)", 0.0, 0.0, 0.0, efforts=("low", "medium", "high", "xhigh"), thinking="adaptive",
              bedrock=False, note="Antigravity fast (agy CLI)", provider_family="antigravity", context_window=1_000_000, max_output=65_536),
    ModelInfo("claude-opus-5-5-high", "Claude Opus 5.5 via Antigravity", 0.0, 0.0, 0.0, efforts=("low", "medium", "high"), thinking="adaptive",
              bedrock=False, note="Antigravity account (agy CLI)", provider_family="antigravity", context_window=200_000, max_output=64_000),
    ModelInfo("claude-sonnet-5-5-high", "Claude Sonnet 5.5 via Antigravity", 0.0, 0.0, 0.0, efforts=("low", "medium", "high"), thinking="adaptive",
              bedrock=False, note="Antigravity account (agy CLI)", provider_family="antigravity", context_window=200_000, max_output=64_000),

    # ---- Cline / OpenCode / Cursor / Copilot Account CLIs
    ModelInfo("cline-auto", "Cline Configured Model", 0.0, 0.0, 0.0, efforts=("low", "medium", "high"), thinking="unknown",
              bedrock=False, note="uses active Cline CLI profile", provider_family="cline", context_window=200_000, max_output=32_000),
    ModelInfo("opencode-auto", "OpenCode Default Model", 0.0, 0.0, 0.0, efforts=("low", "medium", "high"), thinking="unknown",
              bedrock=False, note="uses active OpenCode provider/model", provider_family="opencode", context_window=200_000, max_output=32_000),
    ModelInfo("cursor-auto", "Cursor Agent Default", 0.0, 0.0, 0.0, efforts=("low", "medium", "high"), thinking="unknown",
              bedrock=False, note="uses active Cursor CLI account", provider_family="cursor", context_window=200_000, max_output=32_000),
    ModelInfo("copilot-auto", "GitHub Copilot Default", 0.0, 0.0, 0.0, efforts=("low", "medium", "high"), thinking="unknown",
              bedrock=False, note="uses GitHub Copilot account", provider_family="copilot", context_window=200_000, max_output=32_000),

    # ---- DeepSeek (native thinking + reasoning_content echo)
    ModelInfo("deepseek-reasoner", "DeepSeek Reasoner (Thinking)", 0.28, 0.42, 0.028, efforts=("off", "low", "medium", "high"), thinking="deepseek",
              bedrock=False, note="DeepSeek reasoning_content tool-call loop", provider_family="deepseek", context_window=128_000, max_output=32_000, echo_reasoning_in_tool_loop=True),
    ModelInfo("deepseek-chat", "DeepSeek Chat (V3)", 0.28, 0.42, 0.028, efforts=("off", "low", "medium", "high"), thinking="deepseek",
              bedrock=False, note="fast, optional thinking_mode=enabled", provider_family="deepseek", context_window=128_000, max_output=8_192, echo_reasoning_in_tool_loop=True),

    # ---- Groq / xAI / Mistral / Together
    ModelInfo("llama-3.3-70b-versatile", "Llama 3.3 70B (Groq)", 0.59, 0.79, 0.0, efforts=(), thinking="none",
              bedrock=False, note="Groq ultra-fast inference", provider_family="groq", context_window=128_000, max_output=32_768),
    ModelInfo("deepseek-r1-distill-llama-70b", "DeepSeek R1 Distill 70B (Groq)", 0.75, 0.99, 0.0, efforts=("low", "medium", "high"), thinking="reasoning_effort",
              bedrock=False, note="Groq reasoning model", provider_family="groq", context_window=128_000, max_output=32_768, supports_reasoning_effort=True),
    ModelInfo("grok-3", "Grok 3 (xAI)", 3.0, 15.0, 0.75, efforts=("low", "medium", "high"), thinking="reasoning_effort",
              bedrock=False, note="xAI flagship", provider_family="xai", context_window=131_072, max_output=32_000, supports_reasoning_effort=True),
    ModelInfo("grok-3-mini", "Grok 3 Mini (xAI)", 0.30, 0.50, 0.075, efforts=("low", "high"), thinking="reasoning_effort",
              bedrock=False, note="xAI fast reasoning", provider_family="xai", context_window=131_072, max_output=32_000, supports_reasoning_effort=True),
    ModelInfo("mistral-large-latest", "Mistral Large", 2.0, 6.0, 0.0, efforts=(), thinking="none",
              bedrock=False, note="Mistral AI flagship", provider_family="mistral", context_window=128_000, max_output=32_000),
    ModelInfo("codestral-latest", "Codestral", 0.30, 0.90, 0.0, efforts=(), thinking="none",
              bedrock=False, note="Mistral code specialist", provider_family="mistral", context_window=256_000, max_output=32_000),
    ModelInfo("deepseek-ai/DeepSeek-R1", "DeepSeek-R1 (Together)", 3.0, 7.0, 0.0, efforts=("low", "medium", "high"), thinking="deepseek",
              bedrock=False, note="Together AI hosted", provider_family="together", context_window=128_000, max_output=32_000, echo_reasoning_in_tool_loop=True),
    ModelInfo("Qwen/Qwen2.5-Coder-32B-Instruct", "Qwen2.5 Coder 32B (Together)", 0.80, 0.80, 0.0, efforts=(), thinking="none",
              bedrock=False, note="Together AI code model", provider_family="together", context_window=32_768, max_output=8_192),

    # ---- Local / Air-gapped (Ollama / LM Studio / vLLM)
    ModelInfo("qwen3-coder:30b", "Qwen3 Coder 30B (local)", 0.0, 0.0, 0.0, efforts=(), thinking="none",
              bedrock=False, note="air-gapped local (Ollama)", provider_family="local", context_window=128_000, max_output=8_192),
    ModelInfo("deepseek-r1:32b", "DeepSeek-R1 32B (local)", 0.0, 0.0, 0.0, efforts=(), thinking="deepseek",
              bedrock=False, note="air-gapped local (Ollama)", provider_family="local", context_window=64_000, max_output=8_192, echo_reasoning_in_tool_loop=True),
]
BY_ID = {m.id: m for m in MODELS}
DEFAULT_MODEL = "claude-opus-5-5"

DEFAULT_MODEL_BY_PROVIDER = {
    "claude-account": "sonnet",
    "codex-account": "auto",
    "gpt-account": "gpt-5.3-codex",
    "antigravity-account": "gemini-4-neon-high",
    "cline-account": "auto",
    "gemini-account": "gemini-2.5-pro",
    "opencode-account": "auto",
    "cursor-account": "auto",
    "copilot-account": "auto",
    "anthropic": "claude-opus-5-5",
    "aws": "claude-opus-5-5",
    "bedrock": "claude-opus-5-5",
    "vertex": "claude-opus-5-5",
    "google-cloud": "claude-opus-5-5",
    "foundry": "claude-opus-5-5",
    "deepseek": "deepseek-reasoner",
    "openai": "gpt-5",
    "gemini": "gemini-2.5-pro",
    "openrouter": "deepseek/deepseek-r1",
    "groq": "llama-3.3-70b-versatile",
    "xai": "grok-3",
    "mistral": "mistral-large-latest",
    "together": "deepseek-ai/DeepSeek-R1",
    "ollama": "qwen3-coder:30b",
    "lmstudio": "qwen3-coder:30b",
    "litellm": "deepseek-reasoner",
    "openai-compat": "deepseek-reasoner",
}

PREFIXES = ("global.anthropic.", "us.anthropic.", "eu.anthropic.", "apac.anthropic.", "anthropic.")


def canonical_id(model: str) -> str:
    """Strip platform prefixes / version suffixes so a response's model name finds its price."""
    m = model.strip()
    for p in PREFIXES:
        if m.startswith(p):
            m = m[len(p):]
            break
    m = m.split("@")[0]
    if m.endswith("-v1:0"):
        m = m[: -len("-v1:0")]
    return m


def info(model: str) -> ModelInfo | None:
    return BY_ID.get(canonical_id(model))


def context_window(model: str, default: int = 128_000) -> int:
    mi = info(model)
    return mi.context_window if mi else default


def clamp_effort(model: str, effort: str | None) -> str | None:
    """The nearest effort level the model accepts (None where it takes no effort parameter)."""
    if not effort:
        return None
    eff = str(effort).strip().lower()
    if not eff:
        return None
    mi = info(model)
    if eff == "off":
        if mi is not None and "off" in mi.efforts:
            return "off"
        return None
    levels = mi.efforts if mi else ALL_EFFORTS
    if not levels:
        return None
    if eff in levels:
        return eff
    order = list(ALL_EFFORTS)
    numeric_levels = [lv for lv in levels if lv in order]
    if not numeric_levels:
        return None
    want = order.index(eff) if eff in order else order.index("high")
    return min(numeric_levels, key=lambda lv: abs(order.index(lv) - want))


def cost_usd(model: str, input_tokens: int = 0, output_tokens: int = 0, cache_read: int = 0, cache_write_5m: int = 0, cache_write_1h: int = 0) -> float | None:
    mi = info(model)
    if mi is None:
        return None
    return (input_tokens * mi.input + output_tokens * mi.output + cache_read * mi.cache_read
            + cache_write_5m * mi.input * 1.25 + cache_write_1h * mi.input * 2.0) / 1_000_000


def _g(obj: Any, name: str, default: Any = 0) -> Any:
    if obj is None:
        return default
    v = obj.get(name, default) if isinstance(obj, dict) else getattr(obj, name, default)
    return default if v is None else v


def usage_entries(message: Any) -> list[dict[str, Any]]:
    """Token counts of one response, one entry per model that ran (a refusal fallback adds entries)."""
    usage = _g(message, "usage", None)
    model = _g(message, "model", "")
    its = _g(usage, "iterations", None) or []
    rows = []
    src = its if its else [usage]
    for it in src:
        cc = _g(it, "cache_creation", None)
        w1h = _g(cc, "ephemeral_1h_input_tokens", 0)
        w5m = _g(cc, "ephemeral_5m_input_tokens", None)
        total_w = _g(it, "cache_creation_input_tokens", 0)
        if w5m is None:
            w5m = max(0, total_w - w1h)
        m = _g(it, "model", "") or model
        row = {
            "model": m,
            "type": _g(it, "type", "message"),
            "input_tokens": _g(it, "input_tokens", 0),
            "output_tokens": _g(it, "output_tokens", 0),
            "reasoning_tokens": _g(it, "reasoning_tokens", 0),
            "cache_read_input_tokens": _g(it, "cache_read_input_tokens", 0),
            "cache_write_5m": w5m,
            "cache_write_1h": w1h,
        }
        row["cost_usd"] = cost_usd(m, row["input_tokens"], row["output_tokens"], row["cache_read_input_tokens"], w5m, w1h)
        rows.append(row)
    return rows


class CostMeter:
    """Accumulates tokens and list-price cost over the turns of one agent run."""

    def __init__(self) -> None:
        self.turns: list[dict[str, Any]] = []

    def add(self, message: Any) -> dict[str, Any]:
        rows = usage_entries(message)
        t = {
            "model": _g(message, "model", ""),
            "entries": rows,
            "input_tokens": sum(r["input_tokens"] for r in rows),
            "output_tokens": sum(r["output_tokens"] for r in rows),
            "reasoning_tokens": sum(r.get("reasoning_tokens", 0) for r in rows),
            "cache_read_input_tokens": sum(r["cache_read_input_tokens"] for r in rows),
            "cache_write_tokens": sum(r["cache_write_5m"] + r["cache_write_1h"] for r in rows),
            "cost_usd": None if any(r["cost_usd"] is None for r in rows) else round(sum(r["cost_usd"] for r in rows), 6),
            "fallback": any(r["type"] == "fallback_message" for r in rows),
        }
        self.turns.append(t)
        return t

    def add_raw(
        self,
        model: str,
        *,
        input_tokens: int = 0,
        output_tokens: int = 0,
        reasoning_tokens: int = 0,
        cache_read_input_tokens: int = 0,
        cache_write_tokens: int = 0,
        cost_usd_val: float | None = None,
    ) -> dict[str, Any]:
        c = cost_usd_val if cost_usd_val is not None else cost_usd(model, input_tokens, output_tokens, cache_read_input_tokens, cache_write_tokens)
        t = {
            "model": model,
            "entries": [],
            "input_tokens": int(input_tokens),
            "output_tokens": int(output_tokens),
            "reasoning_tokens": int(reasoning_tokens),
            "cache_read_input_tokens": int(cache_read_input_tokens),
            "cache_write_tokens": int(cache_write_tokens),
            "cost_usd": round(c, 6) if c is not None else None,
            "fallback": False,
        }
        self.turns.append(t)
        return t

    def totals(self) -> dict[str, Any]:
        keys = ("input_tokens", "output_tokens", "reasoning_tokens", "cache_read_input_tokens", "cache_write_tokens")
        out: dict[str, Any] = {k: sum(t.get(k, 0) for t in self.turns) for k in keys}
        known = [t["cost_usd"] for t in self.turns if t["cost_usd"] is not None]
        out["cost_usd"] = round(sum(known), 4)
        out["cost_complete"] = len(known) == len(self.turns)
        out["turns"] = len(self.turns)
        prompt = out["input_tokens"] + out["cache_read_input_tokens"] + out["cache_write_tokens"]
        out["cache_hit_ratio"] = round(out["cache_read_input_tokens"] / prompt, 3) if prompt else 0.0
        out["fallback_turns"] = sum(1 for t in self.turns if t["fallback"])
        return out
