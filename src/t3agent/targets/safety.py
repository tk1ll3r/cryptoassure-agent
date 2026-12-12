"""Write gate shared by HTTP tools, object factories and dynamic tests.

Three operating modes are supported (``operation_mode`` in the run options):

* ``read-only``: only GET/HEAD/OPTIONS are allowed.
* ``safe-active``: state changes are allowed only on an owned lab, staging or test environment,
  with the operator's ``allow_state_change`` flag, a matching ``write_policy`` allowlist and,
  when configured, the approval token environment variable.
* ``unconstrained-authorized``: the operator named an authorized target and explicitly chose the
  unconstrained policy; writes are allowed on that target without an allowlist or approval, but
  the target must still be ``authorized`` and every write is counted for the report.
* policy ``bypass`` resolves to ``unconstrained-authorized`` and also drops the ``authorized``
  flag: the CLI asks the operator before the run, then writes are counted and allowed.

A kill switch (environment ``T3_KILL_SWITCH`` or option ``kill_switch``) blocks every write.
"""
from __future__ import annotations

import fnmatch
import os
from typing import Any

from t3agent.core.runs import RunContext
from t3agent.targets.profile import TargetProfile

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
READ_ONLY = "read-only"
SAFE_ACTIVE = "safe-active"
UNCONSTRAINED = "unconstrained-authorized"
OPERATION_MODES = (READ_ONLY, SAFE_ACTIVE, UNCONSTRAINED)


def _option(ctx: RunContext, name: str) -> Any:
    return (ctx.manifest.options or {}).get(name)


def _kill_switch(ctx: RunContext) -> bool:
    value = os.environ.get("T3_KILL_SWITCH", "")
    if value.strip().lower() in ("1", "true", "yes", "on"):
        return True
    return bool(_option(ctx, "kill_switch"))


def kill_switch_active(ctx: RunContext) -> bool:
    return _kill_switch(ctx)


def resolve_operation_mode(ctx: RunContext, prof: TargetProfile | None = None) -> str:
    """Effective write mode: explicit option, then policy, then the legacy allow_state_change flag."""
    explicit = str(_option(ctx, "operation_mode") or "").strip().lower()
    if explicit in OPERATION_MODES:
        return explicit
    policy = str(getattr(ctx.policy, "mode", "") or "").lower()
    if policy in ("unconstrained", "bypass", UNCONSTRAINED):
        return UNCONSTRAINED
    if policy == "auto":
        if prof is not None and prof.is_lab:
            return UNCONSTRAINED
        return SAFE_ACTIVE if _option(ctx, "allow_state_change") else READ_ONLY
    return SAFE_ACTIVE if _option(ctx, "allow_state_change") else READ_ONLY


def check_write(ctx: RunContext, prof: TargetProfile, method: str, path: str) -> tuple[bool, str]:
    method = (method or "GET").upper()
    if method in SAFE_METHODS:
        return True, "read-only method"
    if _kill_switch(ctx):
        return False, "write kill switch is active"
    mode = resolve_operation_mode(ctx, prof)
    if mode == READ_ONLY:
        return False, "read-only operation mode blocks state-changing requests"
    if not prof.authorized and getattr(ctx.policy, "mode", "") != "bypass":
        return False, f"target '{prof.id}' is marked authorized=false"

    used = int(ctx.cache.get("write_count") or 0)

    if mode == UNCONSTRAINED:
        ctx.cache["write_count"] = used + 1
        return True, "unconstrained-authorized operation mode"

    if not _option(ctx, "allow_state_change"):
        return False, "state-changing request requires allow_state_change=true for this run"
    if prof.is_lab:
        ctx.cache["write_count"] = used + 1
        return True, "owned lab fixture"
    if prof.environment not in ("staging", "test"):
        return False, f"state-changing requests are disabled for environment '{prof.environment}' in safe-active mode"
    policy = prof.service.write_policy if prof.service else None
    if policy is None or not policy.enabled:
        return False, "no write_policy enabled for this target"
    if policy.approval_token_env and not os.environ.get(policy.approval_token_env):
        return False, f"approval token environment variable '{policy.approval_token_env}' is not set"
    key = f"{method} {path}"
    allowed = any(
        fnmatch.fnmatch(key, pattern) or fnmatch.fnmatch(path, pattern)
        for pattern in policy.allowed_operations
    )
    if not allowed:
        return False, f"operation '{key}' is not in write_policy.allowed_operations"
    if policy.max_writes_per_run and used >= policy.max_writes_per_run:
        return False, f"write budget exhausted ({used}/{policy.max_writes_per_run})"
    ctx.cache["write_count"] = used + 1
    return True, "allowed by write policy"


def write_budget(ctx: RunContext) -> dict[str, Any]:
    return {"used": int(ctx.cache.get("write_count") or 0),
            "mode": resolve_operation_mode(ctx),
            "allow_state_change": bool(_option(ctx, "allow_state_change")),
            "kill_switch": _kill_switch(ctx)}
