"""Unified LLM facade over pluggable backends (Anthropic SDK, OpenAI-Compat SSE, Account CLI).

Keeps full backward compatibility with Phase 6 tests (`LLM(conn, model, client=fake_client)`),
while transparently dispatching `deepseek`, `openai`, `gemini`, `openrouter`, `ollama`, and
`openai-compat` connections to `OpenAICompatBackend`.
"""
from __future__ import annotations

from typing import Any

from t3agent.agent import llm_catalog as cat
from t3agent.agent.backends.anthropic_backend import FALLBACK_BETA, AnthropicBackend
from t3agent.agent.backends.openai_compat import OpenAICompatBackend
from t3agent.agent.protocol import EventFn
from t3agent.agent.providers import Connection

__all__ = ["FALLBACK_BETA", "EventFn", "LLM"]


class LLM:
    def __init__(
        self,
        conn: Connection,
        model: str | None = None,
        *,
        effort: str | None = "high",
        max_tokens: int = 64000,
        display: str = "summarized",
        fallbacks: str | None = "default",
        cache_ttl: str | None = None,
        client: Any = None,
        http_client: Any = None,
    ) -> None:
        self.conn = conn
        self.model = model or conn.get("model") or conn.kind.default_model or cat.DEFAULT_MODEL
        self.info = cat.info(self.model)
        raw_eff = str(effort).strip().lower() if effort else ""
        if raw_eff == "off" and not (self.info is not None and self.info.thinking == "none"):
            self.effort: str | None = "off"
        else:
            self.effort = cat.clamp_effort(self.model, effort)
        self.max_tokens = max_tokens
        self.display = display
        self.cache_ttl = cache_ttl
        self.meter = cat.CostMeter()
        self.transport = conn.kind.transport

        if self.transport == "openai_compat":
            self.backend: Any = OpenAICompatBackend(
                conn,
                self.model,
                effort=self.effort,
                max_tokens=max_tokens,
                http_client=http_client,
            )
            self.api_model = self.backend.api_model
            self.fallback_mode = "off"
        elif self.transport == "cli_account":
            self.backend = None  # Executed via CliAccountRunner + stdio MCP Harness Gateway
            self.api_model = self.model
            self.fallback_mode = "cli-native"
        else:
            backend_effort = None if self.effort == "off" else self.effort
            self.backend = AnthropicBackend(
                conn,
                self.model,
                effort=backend_effort,
                max_tokens=max_tokens,
                display=display,
                fallbacks=fallbacks,
                cache_ttl=cache_ttl,
                client=client,
            )
            self.api_model = self.backend.api_model
            self.fallback_mode = self.backend.fallback_mode

    @property
    def context_window(self) -> int:
        return cat.context_window(self.model)

    def describe(self) -> dict[str, Any]:
        return {
            "connection": self.conn.name,
            "provider": self.conn.provider,
            "transport": self.transport,
            "model": self.model,
            "api_model": self.api_model,
            "effort": self.effort,
            "max_tokens": self.max_tokens,
            "context_window": self.context_window,
            "thinking_display": self.display,
            "fallback": self.fallback_mode,
            "price_per_mtok": {"input": self.info.input, "output": self.info.output, "cache_read": self.info.cache_read} if self.info else None,
        }

    def tool_defs(self, specs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if isinstance(self.backend, AnthropicBackend):
            return self.backend.tool_defs(specs)
        from t3agent.agent.backends.openai_compat import to_openai_tools

        return to_openai_tools(specs)

    def request(self, system: str, tools: list[dict[str, Any]], messages: list[Any]) -> dict[str, Any]:
        if isinstance(self.backend, AnthropicBackend):
            return self.backend.request(system, tools, messages)
        if isinstance(self.backend, OpenAICompatBackend):
            return self.backend.request_payload(system, tools, messages)
        return {"model": self.api_model, "system": system, "tools": tools, "messages": messages}

    def turn(self, system: str, tools: list[dict[str, Any]], messages: list[Any], on_event: EventFn | None = None) -> Any:
        if self.backend is None:
            raise RuntimeError(f"connection '{self.conn.name}' ({self.conn.provider}) uses cli_account transport; invoke via CliAccountRunner")
        resp = self.backend.stream_turn(system, tools, messages, on_event=on_event)
        usage = self.meter.add(resp)
        if on_event:
            on_event("usage", usage)
        return resp
