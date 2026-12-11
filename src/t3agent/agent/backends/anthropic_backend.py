"""Anthropic SDK backend (Claude Console, AWS, Bedrock, Vertex, Google Cloud, Foundry).

Preserves adaptive thinking, refusal fallback (server-side or SDK middleware), eager input
streaming, and prompt cache breakpoints identically to the original Phase 6 LLM implementation.
"""
from __future__ import annotations

from typing import Any

from t3agent.agent import llm_catalog as cat
from t3agent.agent.protocol import (
    AuthError,
    ContextLengthError,
    EventFn,
    MalformedToolJsonError,
    RateLimitError,
    TransientError,
    TurnResponse,
    part_to_dict,
)
from t3agent.agent.providers import Connection, api_model_id, build_client

FALLBACK_BETA = "server-side-fallback-2026-07-01"


def _normalize_anthropic_messages(messages: list[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in messages:
        if hasattr(m, "to_wire_dict"):
            m = m.to_wire_dict()
        if isinstance(m, dict):
            c = m.get("content")
            if isinstance(c, list):
                cleaned = []
                for b in c:
                    if isinstance(b, dict) and b.get("type") == "thinking" and "reasoning_content" in b:
                        b = {k: v for k, v in b.items() if k != "reasoning_content"}
                    cleaned.append(b)
                out.append({"role": m["role"], "content": cleaned})
            else:
                out.append({"role": m["role"], "content": c})
        else:
            out.append(part_to_dict(m))
    return out


class AnthropicBackend:
    def __init__(
        self,
        conn: Connection,
        model: str,
        *,
        effort: str | None = "high",
        max_tokens: int = 64000,
        display: str = "summarized",
        fallbacks: str | None = "default",
        cache_ttl: str | None = None,
        client: Any = None,
    ) -> None:
        self.conn = conn
        self.model = model
        self.api_model = api_model_id(conn, model)
        self.info = cat.info(model)
        self.effort = cat.clamp_effort(model, effort)
        self.max_tokens = max_tokens
        self.display = display
        self.cache_ttl = cache_ttl
        self.fallback_mode = "off"
        mw = None
        if fallbacks and self.info and self.info.server_fallback and conn.kind.server_fallback:
            self.fallback_mode = "server:default"
        elif fallbacks and self.info and self.info.fallback_model:
            mw = [{"model": api_model_id(conn, self.info.fallback_model)}]
            self.fallback_mode = f"middleware:{self.info.fallback_model}"
        self.client = client if client is not None else build_client(conn, fallback_middleware=mw)

    def tool_defs(self, specs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{**s, "eager_input_streaming": True} for s in specs]

    def request(self, system: str, tools: list[dict[str, Any]], messages: list[Any]) -> dict[str, Any]:
        cc: dict[str, Any] = {"type": "ephemeral", **({"ttl": self.cache_ttl} if self.cache_ttl else {})}
        kw: dict[str, Any] = {
            "model": self.api_model,
            "max_tokens": self.max_tokens,
            "system": [{"type": "text", "text": system, "cache_control": cc}],
            "tools": self.tool_defs(tools),
            "messages": _normalize_anthropic_messages(messages),
            "cache_control": cc,
        }
        if self.effort == "off":
            kw["thinking"] = {"type": "disabled"}
        else:
            if self.info and self.info.thinking == "budget":
                kw["thinking"] = {"type": "enabled", "budget_tokens": min(16000, self.max_tokens // 2)}
            else:
                kw["thinking"] = {"type": "adaptive", "display": self.display}
            if self.effort:
                kw["output_config"] = {"effort": self.effort}
        if self.fallback_mode == "server:default":
            kw["betas"] = [FALLBACK_BETA]
            kw["fallbacks"] = "default"
        return kw

    def stream_turn(
        self,
        system: str,
        tools: list[dict[str, Any]],
        messages: list[Any],
        on_event: EventFn | None = None,
    ) -> TurnResponse:
        kw = self.request(system, tools, messages)
        try:
            with self.client.beta.messages.stream(**kw) as stream:
                for ev in stream:
                    if on_event is None:
                        continue
                    t = getattr(ev, "type", "")
                    if t == "text":
                        on_event("text", ev.text)
                    elif t == "thinking":
                        on_event("thinking", ev.thinking)
                    elif t == "content_block_start":
                        b = ev.content_block
                        if b.type == "tool_use":
                            on_event("tool_start", b.name)
                        elif b.type == "fallback":
                            on_event("fallback", {"from": getattr(b.from_, "model", None), "to": getattr(b.to, "model", None)})
                        elif b.type in ("thinking", "text"):
                            on_event("block_start", b.type)
                msg = stream.get_final_message()
        except ValueError as e:
            raise MalformedToolJsonError(str(e)) from e
        except Exception as e:
            name = type(e).__name__
            low = str(e).lower()
            status = getattr(e, "status_code", None)
            if status in (401, 403) or "AuthenticationError" in name or "PermissionDenied" in name:
                raise AuthError(str(e)) from e
            if status == 429 or "RateLimitError" in name:
                ra = None
                resp = getattr(e, "response", None)
                if resp is not None and hasattr(resp, "headers"):
                    try:
                        ra = float(resp.headers.get("retry-after", ""))
                    except (ValueError, TypeError):
                        ra = None
                raise RateLimitError(str(e), retry_after_s=ra) from e
            if status == 400 and any(k in low for k in ("context length", "prompt is too long", "maximum context", "too many tokens")):
                raise ContextLengthError(str(e)) from e
            if status in (500, 502, 503, 504, 529) or "APIConnectionError" in name or "Timeout" in name or "Overloaded" in name:
                raise TransientError(str(e)) from e
            raise

        return TurnResponse(
            id=getattr(msg, "id", "msg"),
            model=getattr(msg, "model", self.api_model),
            content=list(getattr(msg, "content", [])),
            stop_reason=getattr(msg, "stop_reason", "end_turn") or "end_turn",
            usage=getattr(msg, "usage", None),
            stop_details=getattr(msg, "stop_details", None),
            raw_message=msg,
        )
