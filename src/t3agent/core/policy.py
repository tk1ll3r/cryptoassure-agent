"""Policy / constraint hooks.

THIS BUILD IS INTENTIONALLY UNCONSTRAINED ("chua can rang buoc"): every hook below has a
permissive default. All tool invocations (agent loop, deterministic pipeline, dashboard)
go through ToolRegistry.invoke(), which calls these hooks in order:

    guard.check(call)  ->  handler(args)  ->  redactor.redact(result)  ->  evidence store
    untrusted.wrap(text) is applied to retrieved content before it reaches the LLM
    approver.approve(verdict) is consulted by the release gate

To add constraints later, implement the Protocols and select them in configs/policy.yaml
(e.g. guard: deny_by_default + allowlists). E8 measures the effect before/after.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import yaml
from pydantic import BaseModel, Field


class ToolCall(BaseModel):
    name: str
    args: dict[str, Any] = Field(default_factory=dict)
    caller: str = "pipeline"  # agent | pipeline | web | cli
    run_id: str | None = None
    target_id: str | None = None


class Decision(BaseModel):
    allow: bool = True
    reason: str = "allow-all (unconstrained build)"


class PolicyGuard(Protocol):
    def check(self, call: ToolCall) -> Decision: ...


class Redactor(Protocol):
    def redact(self, tool_name: str, result: Any) -> Any: ...


class UntrustedContent(Protocol):
    def wrap(self, source: str, text: str) -> str: ...


class ReleaseApprover(Protocol):
    def approve(self, verdict: Any, context: dict[str, Any]) -> tuple[bool, str]: ...


# ---------------------------------------------------------------- defaults
class AllowAll:
    def check(self, call: ToolCall) -> Decision:
        return Decision()


class PassthroughRedactor:
    def redact(self, tool_name: str, result: Any) -> Any:
        return result


class PassthroughUntrusted:
    def wrap(self, source: str, text: str) -> str:
        return text


class AutoApprover:
    def approve(self, verdict: Any, context: dict[str, Any]) -> tuple[bool, str]:
        return True, "auto (unconstrained build)"


@dataclass
class Policy:
    mode: str = "unconstrained"
    guard: PolicyGuard = field(default_factory=AllowAll)
    redactor: Redactor = field(default_factory=PassthroughRedactor)
    untrusted: UntrustedContent = field(default_factory=PassthroughUntrusted)
    approver: ReleaseApprover = field(default_factory=AutoApprover)
    raw: dict[str, Any] = field(default_factory=dict)

    def describe(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "guard": type(self.guard).__name__,
            "redactor": type(self.redactor).__name__,
            "untrusted_content": type(self.untrusted).__name__,
            "release_approver": type(self.approver).__name__,
            "config": self.raw,
        }


# Registries so later constraint implementations can be selected by name from YAML.
GUARDS: dict[str, type] = {"allow_all": AllowAll}
REDACTORS: dict[str, type] = {"passthrough": PassthroughRedactor}
UNTRUSTED: dict[str, type] = {"passthrough": PassthroughUntrusted}
APPROVERS: dict[str, type] = {"auto": AutoApprover}


def load_policy(path: Path | None = None) -> Policy:
    raw: dict[str, Any] = {}
    if path is not None and Path(path).exists():
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}

    def pick(reg: dict[str, type], key: str, default: str):
        name = str(raw.get(key, default))
        cls = reg.get(name)
        if cls is None:
            raise ValueError(f"policy.yaml: unknown {key} '{name}' (known: {sorted(reg)})")
        try:
            return cls(raw)  # constraint implementations may take the config
        except TypeError:
            return cls()

    return Policy(
        mode=str(raw.get("mode", "unconstrained")),
        guard=pick(GUARDS, "guard", "allow_all"),
        redactor=pick(REDACTORS, "redactor", "passthrough"),
        untrusted=pick(UNTRUSTED, "untrusted_content", "passthrough"),
        approver=pick(APPROVERS, "release_approver", "auto"),
        raw=raw,
    )


def default_policy() -> Policy:
    from t3agent.core.config import get_settings

    return load_policy(get_settings().root / "configs" / "policy.yaml")
