"""Tool registry: the single path through which the pipeline, the LLM agent, the MCP gateway
and the dashboard invoke tools.

    policy.guard.check(call) -> timeout-bounded handler(ctx, **args) -> policy.redactor.redact(result) -> evidence store

Tool schemas are fixed JSON schemas (additionalProperties: false); there is no generic shell tool.
"""
from __future__ import annotations

import json
import hashlib
import re
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from t3agent.core.policy import ToolCall
from t3agent.core.runs import RunContext


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict[str, Any]
    handler: Callable[..., dict[str, Any]]
    read_only: bool = True
    category: str = "general"
    version: str = "1.0"
    summarize: Callable[[dict[str, Any]], str] | None = None
    llm_view: Callable[[dict[str, Any]], Any] | None = None
    phase: str = "available"  # available | planned
    timeout_s: float = 120.0


@dataclass
class ToolOutcome:
    ok: bool
    tool: str
    evidence_id: str | None = None
    result: Any = None
    error: str | None = None
    denied: bool = False
    duration_s: float = 0.0

    def for_llm(self, tool: Tool | None, max_chars: int = 30000) -> str:
        if not self.ok:
            return json.dumps({"error": self.error, "denied": self.denied, "evidence_id": self.evidence_id})
        view = tool.llm_view(self.result) if tool and tool.llm_view else self.result
        text = json.dumps({"evidence_id": self.evidence_id, "result": view}, default=str, ensure_ascii=False)
        if len(text) > max_chars:
            text = text[:max_chars] + f'... [truncated {len(text) - max_chars} chars; full result in evidence {self.evidence_id}; call read_evidence to inspect]'
        return text


def _timeout_for(t: "Tool") -> float:
    """configs/agent.yaml `tools.timeouts.<name>` overrides a tool's default timeout (large repos need longer scans)."""
    try:
        from t3agent.core.config import get_settings

        v = ((get_settings().raw.get("tools") or {}).get("timeouts") or {}).get(t.name)
        return float(v) if v else t.timeout_s
    except Exception:
        return t.timeout_s


TOOLS: dict[str, Tool] = {}
_SENSITIVE_FIELD = re.compile(r"(?:authorization|cookie|token|secret|password|passwd|api[-_]?key|private[-_]?key|dpop|signature|nonce|jti|plaintext|ciphertext|key[-_]?material)", re.I)
_SAFE_QUERY_FIELD = re.compile(r"^(?:id|uuid|key_id|keyid|object_id|user_id|userid|page|limit|offset)$", re.I)


def _fingerprint_secret(value: Any) -> str:
    raw = value if isinstance(value, bytes) else str(value).encode("utf-8", errors="replace")
    return f"<REDACTED:sha256:{hashlib.sha256(raw).hexdigest()[:12]}>"


def _safe_url(value: str) -> str:
    try:
        parts = urlsplit(value)
        query = [(k, v if _SAFE_QUERY_FIELD.fullmatch(k) and not _SENSITIVE_FIELD.search(k) else "<REDACTED>")
                 for k, v in parse_qsl(parts.query, keep_blank_values=True)]
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))
    except Exception:
        return value


def safe_tool_args(value: Any, key: str = "") -> Any:
    """Redact credential-bearing request arguments before they enter the evidence ledger."""
    if _SENSITIVE_FIELD.search(key):
        return _fingerprint_secret(value)
    if isinstance(value, dict):
        return {str(k): safe_tool_args(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [safe_tool_args(v, key) for v in value]
    if isinstance(value, tuple):
        return [safe_tool_args(v, key) for v in value]
    if isinstance(value, str) and (key.lower() in {"url", "uri"}):
        return _safe_url(value)
    if isinstance(value, str) and key.lower() in {"body", "data"}:
        try:
            parsed = json.loads(value)
        except (ValueError, TypeError):
            return value
        return json.dumps(safe_tool_args(parsed), ensure_ascii=False, separators=(",", ":"))
    return value


def obj(props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": list(props) if required is None else required, "additionalProperties": False}


def tool(
    name: str,
    description: str,
    schema: dict[str, Any],
    *,
    read_only: bool = True,
    category: str = "general",
    version: str = "1.0",
    summarize=None,
    llm_view=None,
    timeout_s: float = 120.0,
):
    def deco(fn):
        TOOLS[name] = Tool(name, description, schema, fn, read_only, category, version, summarize, llm_view, timeout_s=timeout_s)
        return fn

    return deco


def _call_with_timeout(fn: Callable[..., Any], timeout_s: float, ctx: RunContext, args: dict[str, Any]) -> Any:
    if not timeout_s or timeout_s <= 0:
        return fn(ctx, **args)
    ex = ThreadPoolExecutor(max_workers=1)
    fut = ex.submit(fn, ctx, **args)
    try:
        return fut.result(timeout=timeout_s)
    except FuturesTimeoutError:
        fut.cancel()
        raise TimeoutError(f"tool timed out after {timeout_s:g}s")
    finally:
        ex.shutdown(wait=False, cancel_futures=True)


class ToolRegistry:
    def __init__(self, names: list[str] | None = None, exclude: list[str] | None = None):
        import t3agent.agent.agent_tools  # noqa: F401
        import t3agent.agent.toolset  # noqa: F401
        import t3agent.tools.recon  # noqa: F401

        sel = sorted(TOOLS) if names is None else names
        self.tools = {n: TOOLS[n] for n in sel if n in TOOLS and n not in (exclude or [])}

    def specs(self) -> list[dict[str, Any]]:
        """Deterministic order (stable prompt-cache prefix)."""
        return [{"name": t.name, "description": t.description, "input_schema": t.input_schema} for t in sorted(self.tools.values(), key=lambda t: t.name)]

    def get(self, name: str) -> Tool | None:
        return self.tools.get(name)

    def invoke(self, ctx: RunContext, name: str, args: dict[str, Any] | None = None, *, caller: str = "pipeline", target_id: str | None = None) -> ToolOutcome:
        args = dict(args or {})
        t = self.tools.get(name)
        if t is None:
            return ToolOutcome(False, name, error=f"unknown tool '{name}'")
        call = ToolCall(name=name, args=args, caller=caller, run_id=ctx.run_id, target_id=target_id or args.get("target_id"))
        decision = ctx.policy.guard.check(call)
        if not decision.allow:
            rec = ctx.evidence.add(
                kind="decision",
                tool=name,
                args=args,
                result={"allow": False, "reason": decision.reason, "caller": caller},
                summary=f"DENIED {name}: {decision.reason}",
                target_id=call.target_id,
            )
            return ToolOutcome(False, name, rec.evidence_id, error=f"denied by policy: {decision.reason}", denied=True)
        ctx.emit("tool", f"{caller} -> {name}", tool=name, caller=caller)
        t0 = time.time()
        try:
            result = _call_with_timeout(t.handler, _timeout_for(t), ctx, args)
            ok, err = True, None
        except TypeError as e:
            result, ok, err = {"error": f"bad arguments: {e}"}, False, f"bad arguments: {e}"
        except TimeoutError as e:
            result, ok, err = {"error": str(e), "timeout_s": t.timeout_s}, False, str(e)
        except Exception as e:
            result, ok, err = {"error": f"{type(e).__name__}: {e}", "traceback": traceback.format_exc()[-1500:]}, False, f"{type(e).__name__}: {e}"
        result = ctx.policy.redactor.redact(name, result)
        dur = round(time.time() - t0, 3)
        summary = ""
        if ok and t.summarize:
            try:
                summary = t.summarize(result)
            except Exception:
                summary = ""
        rec = ctx.evidence.add(
            kind="tool_call",
            tool=name,
            tool_version=t.version,
            args={**ctx.policy.redactor.redact(f"{name}:args", safe_tool_args(args)), "_caller": caller},
            result=result,
            summary=summary or (err or ""),
            target_id=call.target_id,
        )
        return ToolOutcome(ok, name, rec.evidence_id, result, err, False, dur)
