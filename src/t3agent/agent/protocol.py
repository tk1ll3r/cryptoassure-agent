"""Protocol-agnostic LLM turn intermediate representation (modeled after dsh-llm).

Decouples the agent harness (SessionSurface, Compaction, Steering, Loop) from any single
vendor's wire types while preserving provider-specific reasoning invariants:
  * Anthropic: echoes thinking + signature blocks unchanged across turns.
  * DeepSeek: echoes reasoning_content across assistant tool-call turns within the active
    user turn cycle (required by DeepSeek API) and clears reasoning_content from older cycles.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Protocol

EventFn = Callable[[str, Any], None]


# ---------------------------------------------------------------- error taxonomy
class LlmError(RuntimeError):
    """Base error raised by LLM backends, classified for harness retry / recovery."""

    retryable: bool = False


class AuthError(LlmError):
    retryable = False


class RateLimitError(LlmError):
    retryable = True

    def __init__(self, message: str, retry_after_s: float | None = None):
        super().__init__(message)
        self.retry_after_s = retry_after_s


class TransientError(LlmError):
    retryable = True


class ContextLengthError(LlmError):
    retryable = False


class MalformedToolJsonError(ValueError, LlmError):
    """Subclass of ValueError for backward compatibility with existing loop retry logic."""

    retryable = True


# ---------------------------------------------------------------- canonical content parts
@dataclass
class TextPart:
    text: str
    type: str = "text"

    def to_dict(self) -> dict[str, Any]:
        return {"type": "text", "text": self.text}


@dataclass
class ThinkingPart:
    thinking: str = ""
    signature: str | None = None
    reasoning_content: str | None = None
    redacted: bool = False
    data: str | None = None
    type: str = "thinking"

    def to_dict(self) -> dict[str, Any]:
        if self.redacted:
            return {"type": "redacted_thinking", "data": self.data or ""}
        out: dict[str, Any] = {"type": "thinking", "thinking": self.thinking}
        if self.signature is not None:
            out["signature"] = self.signature
        if self.reasoning_content is not None:
            out["reasoning_content"] = self.reasoning_content
        return out


@dataclass
class ToolCallPart:
    id: str
    name: str
    input: dict[str, Any]
    type: str = "tool_use"

    def to_dict(self) -> dict[str, Any]:
        return {"type": "tool_use", "id": self.id, "name": self.name, "input": self.input}


@dataclass
class ToolResultPart:
    tool_use_id: str
    content: str
    is_error: bool = False
    type: str = "tool_result"

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": "tool_result", "tool_use_id": self.tool_use_id, "content": self.content}
        if self.is_error:
            out["is_error"] = True
        return out


@dataclass
class FallbackPart:
    from_model: str | None = None
    to_model: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)
    type: str = "fallback"

    def to_dict(self) -> dict[str, Any]:
        return self.raw or {"type": "fallback", "from": {"model": self.from_model}, "to": {"model": self.to_model}}


Part = TextPart | ThinkingPart | ToolCallPart | ToolResultPart | FallbackPart | dict[str, Any]


def part_to_dict(p: Any) -> dict[str, Any]:
    if isinstance(p, dict):
        return p
    if hasattr(p, "to_dict"):
        return p.to_dict()
    if hasattr(p, "model_dump"):
        return p.model_dump(mode="json", exclude_none=True, by_alias=True)
    return {k: v for k, v in vars(p).items() if not k.startswith("_")}


def part_from_dict(d: dict[str, Any]) -> Part:
    t = d.get("type", "")
    if t == "text":
        return TextPart(text=str(d.get("text", "")))
    if t == "thinking":
        return ThinkingPart(
            thinking=str(d.get("thinking", "")),
            signature=d.get("signature"),
            reasoning_content=d.get("reasoning_content"),
        )
    if t == "redacted_thinking":
        return ThinkingPart(redacted=True, data=d.get("data", ""), type="redacted_thinking")
    if t == "tool_use":
        return ToolCallPart(id=str(d.get("id", "")), name=str(d.get("name", "")), input=dict(d.get("input") or {}))
    if t == "tool_result":
        return ToolResultPart(tool_use_id=str(d.get("tool_use_id", "")), content=str(d.get("content", "")), is_error=bool(d.get("is_error")))
    if t == "fallback":
        return FallbackPart(
            from_model=(d.get("from") or {}).get("model") if isinstance(d.get("from"), dict) else None,
            to_model=(d.get("to") or {}).get("model") if isinstance(d.get("to"), dict) else None,
            raw=d,
        )
    return d


@dataclass
class CanonicalMessage:
    role: Literal["user", "assistant"]
    content: str | list[Any]
    seq: int = 0
    meta: dict[str, Any] = field(default_factory=dict)

    def to_wire_dict(self) -> dict[str, Any]:
        """Standard Anthropic-shaped message dict (used directly by AnthropicBackend & transcripts)."""
        if isinstance(self.content, str):
            return {"role": self.role, "content": self.content}
        return {"role": self.role, "content": [part_to_dict(p) if isinstance(p, (TextPart, ThinkingPart, ToolCallPart, ToolResultPart, FallbackPart)) else p for p in self.content]}

    def to_json_dict(self) -> dict[str, Any]:
        if isinstance(self.content, str):
            c: Any = self.content
        else:
            c = [part_to_dict(p) for p in self.content]
        return {"role": self.role, "content": c, "seq": self.seq, "meta": self.meta}

    @classmethod
    def from_json_dict(cls, d: dict[str, Any]) -> "CanonicalMessage":
        c = d.get("content")
        if isinstance(c, list):
            c = [part_from_dict(x) if isinstance(x, dict) else x for x in c]
        return cls(role=d["role"], content=c, seq=int(d.get("seq", 0)), meta=dict(d.get("meta") or {}))


@dataclass
class TurnUsage:
    model: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    reasoning_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_creation_input_tokens: int = 0
    cache_creation: dict[str, Any] | None = None
    iterations: list[dict[str, Any]] | None = None


@dataclass
class TurnResponse:
    """Normalized model turn returned by every backend; duck-type compatible with BetaMessage."""

    id: str
    model: str
    content: list[Any]
    stop_reason: str  # tool_use | end_turn | max_tokens | refusal | pause_turn | stop_sequence
    usage: Any
    stop_details: Any = None
    raw_message: Any = None


class LLMBackend(Protocol):
    def stream_turn(
        self,
        system: str,
        tools: list[dict[str, Any]],
        messages: list[Any],
        on_event: EventFn | None = None,
    ) -> TurnResponse: ...
