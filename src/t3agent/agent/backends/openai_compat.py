"""Pure-httpx OpenAI-compatible SSE streaming backend (DeepSeek, OpenAI, Gemini, OpenRouter, Ollama, vLLM).

Zero extra SDK dependencies (uses core httpx). Built specifically to satisfy DeepSeek's strict
multi-turn tool-calling protocol:
  * Preserves `reasoning_content` verbatim on assistant messages within the active user turn cycle
    (DeepSeek API returns HTTP 400 if reasoning_content is omitted during tool loops).
  * Strips `reasoning_content` from assistant messages belonging to earlier user turn cycles to
    save input tokens and preserve KV-cache efficiency.
  * Parses DeepSeek (`prompt_cache_hit_tokens`), OpenAI/Gemini (`prompt_tokens_details.cached_tokens`),
    and reasoning token counts (`completion_tokens_details.reasoning_tokens`).
"""
from __future__ import annotations

import json
import os
from typing import Any

import httpx

from t3agent.agent import llm_catalog as cat
from t3agent.agent.protocol import (
    AuthError,
    ContextLengthError,
    EventFn,
    MalformedToolJsonError,
    RateLimitError,
    TextPart,
    ThinkingPart,
    ToolCallPart,
    TransientError,
    TurnResponse,
    TurnUsage,
    part_to_dict,
)
from t3agent.agent.providers import Connection

DEFAULT_BASE_URLS = {
    "deepseek": "https://api.deepseek.com/v1",
    "openai": "https://api.openai.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "openrouter": "https://openrouter.ai/api/v1",
    "groq": "https://api.groq.com/openai/v1",
    "xai": "https://api.x.ai/v1",
    "mistral": "https://api.mistral.ai/v1",
    "together": "https://api.together.xyz/v1",
    "ollama": "http://127.0.0.1:11434/v1",
    "lmstudio": "http://127.0.0.1:1234/v1",
    "litellm": "http://127.0.0.1:4000/v1",
    "openai-compat": "http://127.0.0.1:8000/v1",
}

DEFAULT_API_KEY_ENVS = {
    "deepseek": "DEEPSEEK_API_KEY",
    "openai": "OPENAI_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "groq": "GROQ_API_KEY",
    "xai": "XAI_API_KEY",
    "mistral": "MISTRAL_API_KEY",
    "together": "TOGETHER_API_KEY",
    "ollama": "",
    "lmstudio": "",
    "litellm": "LITELLM_API_KEY",
    "openai-compat": "OPENAI_API_KEY",
}

FINISH_MAP = {
    "stop": "end_turn",
    "tool_calls": "tool_use",
    "function_call": "tool_use",
    "length": "max_tokens",
    "content_filter": "refusal",
}


def resolve_base_url(conn: Connection) -> str:
    url = conn.get("base_url") or DEFAULT_BASE_URLS.get(conn.provider, "")
    return str(url).rstrip("/")


def resolve_api_key(conn: Connection) -> str | None:
    var = conn.get("api_key_env")
    if var is None:
        var = DEFAULT_API_KEY_ENVS.get(conn.provider, "")
    if not var:
        return None
    return os.environ.get(var) or None


def _is_tool_result_message(msg: dict[str, Any]) -> bool:
    if msg.get("role") != "user":
        return False
    c = msg.get("content")
    return isinstance(c, list) and bool(c) and all(isinstance(b, dict) and b.get("type") == "tool_result" for b in c)


def to_openai_messages(system: str, messages: list[Any], *, echo_reasoning_in_active_turn: bool = True) -> list[dict[str, Any]]:
    """Convert canonical/Anthropic-shaped messages to OpenAI Chat Completions format.

    DeepSeek rule: preserve `reasoning_content` on assistant turns that occur AFTER the last
    non-tool-result user message (i.e. inside the active tool-calling cycle), and omit it from
    earlier completed cycles.
    """
    raw_msgs: list[dict[str, Any]] = []
    for m in messages:
        if hasattr(m, "to_wire_dict"):
            raw_msgs.append(m.to_wire_dict())
        elif isinstance(m, dict):
            c = m.get("content")
            if isinstance(c, list):
                raw_msgs.append({"role": m["role"], "content": [part_to_dict(x) for x in c]})
            else:
                raw_msgs.append({"role": m["role"], "content": c})

    # Find index of the latest genuine user prompt (not a tool_result bundle)
    last_human_idx = -1
    for i, m in enumerate(raw_msgs):
        if m.get("role") == "user" and not _is_tool_result_message(m):
            last_human_idx = i

    out: list[dict[str, Any]] = [{"role": "system", "content": system}]
    for i, m in enumerate(raw_msgs):
        role = m.get("role")
        content = m.get("content")
        if role == "user":
            if isinstance(content, str):
                out.append({"role": "user", "content": content})
            elif isinstance(content, list):
                text_parts: list[str] = []
                for b in content:
                    bt = b.get("type")
                    if bt == "tool_result":
                        out.append({
                            "role": "tool",
                            "tool_call_id": str(b.get("tool_use_id", "")),
                            "content": str(b.get("content", "")),
                        })
                    elif bt == "text":
                        text_parts.append(str(b.get("text", "")))
                if text_parts:
                    out.append({"role": "user", "content": "\n".join(text_parts)})
        elif role == "assistant":
            if isinstance(content, str):
                out.append({"role": "assistant", "content": content})
                continue
            texts: list[str] = []
            reasonings: list[str] = []
            tool_calls: list[dict[str, Any]] = []
            for b in content or []:
                bt = b.get("type")
                if bt == "text":
                    texts.append(str(b.get("text", "")))
                elif bt == "thinking":
                    rc = b.get("reasoning_content")
                    if rc is None:
                        rc = b.get("thinking")
                    if rc:
                        reasonings.append(str(rc))
                elif bt == "tool_use":
                    tool_calls.append({
                        "id": str(b.get("id", "")),
                        "type": "function",
                        "function": {
                            "name": str(b.get("name", "")),
                            "arguments": json.dumps(b.get("input") or {}, ensure_ascii=False),
                        },
                    })
            amsg: dict[str, Any] = {"role": "assistant", "content": "\n".join(texts) if texts else (None if tool_calls else "")}
            if tool_calls:
                amsg["tool_calls"] = tool_calls
            if echo_reasoning_in_active_turn and i > last_human_idx and reasonings:
                amsg["reasoning_content"] = "\n".join(reasonings)
            out.append(amsg)
    return out


def to_openai_tools(specs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": s["name"],
                "description": s.get("description", ""),
                "parameters": s.get("input_schema", {"type": "object", "properties": {}}),
            },
        }
        for s in specs
    ]


def _classify_http_error(status: int, body: str, headers: Any) -> Exception:
    low = body.lower()
    if status in (401, 403):
        return AuthError(f"HTTP {status}: {body[:400]}")
    if status == 429:
        ra = None
        try:
            ra = float(headers.get("retry-after", ""))
        except (ValueError, TypeError, AttributeError):
            ra = None
        return RateLimitError(f"HTTP 429 rate limited: {body[:400]}", retry_after_s=ra)
    if status == 400 and any(k in low for k in ("context length", "maximum context", "too many tokens", "exceeds the context", "token limit")):
        return ContextLengthError(f"HTTP 400 context overflow: {body[:400]}")
    if status in (408, 409, 500, 502, 503, 504):
        return TransientError(f"HTTP {status}: {body[:400]}")
    return RuntimeError(f"HTTP {status}: {body[:500]}")


class OpenAICompatBackend:
    """Streaming SSE Chat Completions backend for DeepSeek, OpenAI, Gemini, OpenRouter, Ollama & vLLM."""

    def __init__(
        self,
        conn: Connection,
        model: str,
        *,
        effort: str | None = "high",
        max_tokens: int = 8192,
        timeout: float = 180.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.conn = conn
        self.model = model
        self.api_model = model
        self.info = cat.info(model)
        raw_eff = str(effort).strip().lower() if effort else ""
        if raw_eff == "off" and self.info is None and self.conn.provider == "deepseek":
            self.effort: str | None = "off"
        else:
            self.effort = cat.clamp_effort(model, effort)
        self.max_tokens = min(max_tokens, self.info.max_output) if (self.info and self.info.max_output) else max_tokens
        self.base_url = resolve_base_url(conn)
        self.api_key = resolve_api_key(conn)
        self.timeout = timeout
        self._client = http_client
        self.fallback_mode = "off"

    def _headers(self) -> dict[str, str]:
        h = {"Content-Type": "application/json", "Accept": "text/event-stream"}
        if self.api_key:
            h["Authorization"] = f"Bearer {self.api_key}"
        if self.conn.provider == "openrouter":
            h["HTTP-Referer"] = "https://github.com/tk1ll3r/cryptoassure-agent"
            h["X-Title"] = "CryptoAssure Agent"
        return h

    def _echo_reasoning(self) -> bool:
        if self.conn.provider == "deepseek":
            return True
        return bool(self.info and self.info.echo_reasoning_in_tool_loop)

    def request_payload(self, system: str, tools: list[dict[str, Any]], messages: list[Any]) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.api_model,
            "messages": to_openai_messages(system, messages, echo_reasoning_in_active_turn=self._echo_reasoning()),
            "stream": True,
            "max_tokens": self.max_tokens,
        }
        if self.conn.provider in ("deepseek", "openai", "openrouter", "gemini", "groq", "xai", "together", "litellm", "openai-compat"):
            payload["stream_options"] = {"include_usage": True}
        if tools:
            payload["tools"] = to_openai_tools(tools)
            payload["tool_choice"] = "auto"

        # DeepSeek thinking toggle (explicit thinking_mode="disabled" always disables; else honor effort & model)
        tm = self.conn.get("thinking_mode")
        if self.conn.provider == "deepseek":
            if tm == "disabled":
                payload["thinking"] = {"type": "disabled"}
            elif self.effort == "off":
                payload["thinking"] = {"type": "disabled"}
            elif tm == "enabled" or self.model == "deepseek-reasoner" or self.effort in ("low", "medium", "high", "xhigh", "max"):
                payload["thinking"] = {"type": "enabled"}

        # OpenAI / Gemini / OpenRouter / xAI / Groq / OpenAI-Compat reasoning_effort where supported
        supports_re = (
            (self.info is not None and self.info.supports_reasoning_effort)
            or (self.info is None and self.conn.provider in ("openai", "gemini", "openrouter", "xai", "groq", "litellm", "openai-compat"))
        )
        if self.effort and self.effort != "off" and supports_re:
            eff_map = {"xhigh": "high", "max": "high"}
            payload["reasoning_effort"] = eff_map.get(self.effort, self.effort)
        return payload

    def _client_ctx(self) -> tuple[httpx.Client, bool]:
        if self._client is not None:
            return self._client, False
        return httpx.Client(timeout=httpx.Timeout(self.timeout, connect=20.0)), True

    def list_models(self) -> list[dict[str, Any]]:
        client, owned = self._client_ctx()
        try:
            r = client.get(f"{self.base_url}/models", headers={k: v for k, v in self._headers().items() if k != "Accept"}, timeout=20.0)
            if r.status_code >= 400:
                raise _classify_http_error(r.status_code, r.text, r.headers)
            data = r.json()
            items = data.get("data") if isinstance(data, dict) else (data if isinstance(data, list) else [])
            rows = []
            for item in items:
                mid = item.get("id") if isinstance(item, dict) else str(item)
                mi = cat.info(mid)
                rows.append({
                    "id": mid,
                    "api_id": mid,
                    "name": mi.name if mi else mid,
                    "input": mi.input if mi else None,
                    "output": mi.output if mi else None,
                    "cache_read": mi.cache_read if mi else None,
                    "efforts": list(mi.efforts) if mi else [],
                    "note": mi.note if mi else "",
                    "context": mi.context_window if mi else None,
                    "source": "models api",
                })
            return rows
        finally:
            if owned:
                client.close()

    def stream_turn(
        self,
        system: str,
        tools: list[dict[str, Any]],
        messages: list[Any],
        on_event: EventFn | None = None,
    ) -> TurnResponse:
        payload = self.request_payload(system, tools, messages)
        client, owned = self._client_ctx()
        text_chunks: list[str] = []
        reasoning_chunks: list[str] = []
        tc_acc: dict[int, dict[str, str]] = {}
        finish_reason: str | None = None
        resp_id = "chatcmpl"
        resp_model = self.api_model
        raw_usage: dict[str, Any] = {}
        started_block: str | None = None

        try:
            with client.stream("POST", f"{self.base_url}/chat/completions", headers=self._headers(), json=payload) as resp:
                if resp.status_code >= 400:
                    body = resp.read().decode("utf-8", errors="replace")
                    raise _classify_http_error(resp.status_code, body, resp.headers)

                ctype = resp.headers.get("content-type", "")
                if "application/json" in ctype and "event-stream" not in ctype:
                    # Non-streaming JSON fallback (some local proxies ignore stream=true)
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                    return self._parse_non_stream(data, on_event)

                for raw_line in resp.iter_lines():
                    line = raw_line.strip()
                    if not line or line.startswith(":"):
                        continue
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        break
                    try:
                        chunk = json.loads(data_str)
                    except json.JSONDecodeError:
                        continue
                    if chunk.get("id"):
                        resp_id = chunk["id"]
                    if chunk.get("model"):
                        resp_model = chunk["model"]
                    if chunk.get("usage"):
                        raw_usage = chunk["usage"]

                    choices = chunk.get("choices") or []
                    if not choices:
                        continue
                    ch = choices[0]
                    if ch.get("finish_reason"):
                        finish_reason = ch["finish_reason"]
                    delta = ch.get("delta") or {}

                    rc = delta.get("reasoning_content") or delta.get("reasoning")
                    if rc:
                        if started_block != "thinking":
                            started_block = "thinking"
                            if on_event:
                                on_event("block_start", "thinking")
                        reasoning_chunks.append(rc)
                        if on_event:
                            on_event("thinking", rc)

                    txt = delta.get("content")
                    if txt:
                        if started_block != "text":
                            started_block = "text"
                            if on_event:
                                on_event("block_start", "text")
                        text_chunks.append(txt)
                        if on_event:
                            on_event("text", txt)

                    for tc in delta.get("tool_calls") or []:
                        idx = int(tc.get("index", 0))
                        slot = tc_acc.setdefault(idx, {"id": "", "name": "", "arguments": ""})
                        if tc.get("id"):
                            slot["id"] = tc["id"]
                        fn = tc.get("function") or {}
                        if fn.get("name"):
                            if not slot["name"] and on_event:
                                on_event("tool_start", fn["name"])
                            slot["name"] += fn["name"]
                        if fn.get("arguments"):
                            slot["arguments"] += fn["arguments"]
        except (httpx.TimeoutException, httpx.ConnectError, httpx.RemoteProtocolError) as e:
            raise TransientError(f"network error calling {self.base_url}: {e}") from e
        finally:
            if owned:
                client.close()

        return self._build_response(resp_id, resp_model, reasoning_chunks, text_chunks, tc_acc, finish_reason, raw_usage)

    def _parse_non_stream(self, data: dict[str, Any], on_event: EventFn | None) -> TurnResponse:
        ch = (data.get("choices") or [{}])[0]
        msg = ch.get("message") or {}
        rc = msg.get("reasoning_content") or msg.get("reasoning") or ""
        txt = msg.get("content") or ""
        if rc and on_event:
            on_event("block_start", "thinking")
            on_event("thinking", rc)
        if txt and on_event:
            on_event("block_start", "text")
            on_event("text", txt)
        tc_acc: dict[int, dict[str, str]] = {}
        for i, tc in enumerate(msg.get("tool_calls") or []):
            fn = tc.get("function") or {}
            if on_event and fn.get("name"):
                on_event("tool_start", fn["name"])
            tc_acc[i] = {"id": tc.get("id", f"call_{i}"), "name": fn.get("name", ""), "arguments": fn.get("arguments", "{}")}
        return self._build_response(
            data.get("id", "chatcmpl"),
            data.get("model", self.api_model),
            [rc] if rc else [],
            [txt] if txt else [],
            tc_acc,
            ch.get("finish_reason"),
            data.get("usage") or {},
        )

    def _build_response(
        self,
        resp_id: str,
        resp_model: str,
        reasoning_chunks: list[str],
        text_chunks: list[str],
        tc_acc: dict[int, dict[str, str]],
        finish_reason: str | None,
        raw_usage: dict[str, Any],
    ) -> TurnResponse:
        parts: list[Any] = []
        rc_full = "".join(reasoning_chunks)
        if rc_full:
            parts.append(ThinkingPart(thinking=rc_full, reasoning_content=rc_full))
        txt_full = "".join(text_chunks)
        if txt_full:
            parts.append(TextPart(text=txt_full))

        for idx in sorted(tc_acc):
            slot = tc_acc[idx]
            raw_args = slot["arguments"].strip() or "{}"
            try:
                parsed = json.loads(raw_args)
            except json.JSONDecodeError as e:
                if finish_reason == "length":
                    # Truncated tool input at max_tokens — surface as tool call so loop sends max_tokens recovery
                    parsed = {"_truncated_raw": raw_args[:500]}
                else:
                    raise MalformedToolJsonError(f"tool '{slot['name']}' returned unparseable JSON: {e}") from e
            parts.append(ToolCallPart(id=slot["id"] or f"call_{idx}", name=slot["name"], input=parsed if isinstance(parsed, dict) else {"value": parsed}))

        stop = FINISH_MAP.get(finish_reason or "", "end_turn")
        if any(isinstance(p, ToolCallPart) for p in parts) and stop == "end_turn":
            stop = "tool_use"

        usage = _parse_openai_usage(resp_model, raw_usage)
        return TurnResponse(id=resp_id, model=resp_model, content=parts, stop_reason=stop, usage=usage)


def _parse_openai_usage(model: str, raw: dict[str, Any]) -> TurnUsage:
    prompt_total = int(raw.get("prompt_tokens") or 0)
    completion_total = int(raw.get("completion_tokens") or 0)
    # DeepSeek returns prompt_cache_hit_tokens & prompt_cache_miss_tokens at top level;
    # OpenAI / Gemini return prompt_tokens_details.cached_tokens.
    cache_hit = int(raw.get("prompt_cache_hit_tokens") or 0)
    if not cache_hit:
        ptd = raw.get("prompt_tokens_details") or {}
        cache_hit = int(ptd.get("cached_tokens") or 0)
    uncached_in = int(raw.get("prompt_cache_miss_tokens") or max(0, prompt_total - cache_hit))
    ctd = raw.get("completion_tokens_details") or {}
    reasoning_toks = int(ctd.get("reasoning_tokens") or 0)
    return TurnUsage(
        model=model,
        input_tokens=uncached_in,
        output_tokens=completion_total,
        reasoning_tokens=reasoning_toks,
        cache_read_input_tokens=cache_hit,
        cache_creation_input_tokens=0,
    )
