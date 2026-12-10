"""Tool registry: the single path through which the pipeline, the LLM agent and the dashboard
invoke tools.

    policy.guard.check(call) -> handler(ctx, **args) -> policy.redactor.redact(result) -> evidence store

Tool schemas are fixed JSON schemas (additionalProperties: false); there is no generic shell tool.
"""
from __future__ import annotations

import json
import time
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable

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
            text = text[:max_chars] + f'... [truncated {len(text) - max_chars} chars; full result in evidence {self.evidence_id}]'
        return text


TOOLS: dict[str, Tool] = {}


def obj(props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": list(props) if required is None else required, "additionalProperties": False}


def tool(name: str, description: str, schema: dict[str, Any], *, read_only: bool = True, category: str = "general", version: str = "1.0", summarize=None, llm_view=None):
    def deco(fn):
        TOOLS[name] = Tool(name, description, schema, fn, read_only, category, version, summarize, llm_view)
        return fn

    return deco


class ToolRegistry:
    def __init__(self, names: list[str] | None = None, exclude: list[str] | None = None):
        import t3agent.agent.toolset  # noqa: F401  (registers the tools)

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
            rec = ctx.evidence.add(kind="decision", tool=name, args=args, result={"allow": False, "reason": decision.reason, "caller": caller}, summary=f"DENIED {name}: {decision.reason}", target_id=call.target_id)
            return ToolOutcome(False, name, rec.evidence_id, error=f"denied by policy: {decision.reason}", denied=True)
        ctx.emit("tool", f"{caller} -> {name}", tool=name, caller=caller)
        t0 = time.time()
        try:
            result = t.handler(ctx, **args)
            ok, err = True, None
        except TypeError as e:
            result, ok, err = {"error": f"bad arguments: {e}"}, False, f"bad arguments: {e}"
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
        rec = ctx.evidence.add(kind="tool_call", tool=name, tool_version=t.version, args={**args, "_caller": caller}, result=result, summary=summary or (err or ""), target_id=call.target_id)
        return ToolOutcome(ok, name, rec.evidence_id, result, err, False, dur)
