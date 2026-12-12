"""Official account-login CLI runners (Claude Pro/Max, ChatGPT/Codex, Google Gemini CLI).

Uses ONLY documented, sanctioned CLI interfaces — never reads or spoofs private OAuth tokens.
Every tool invocation flows through CryptoAssure's local stdio MCP Harness Gateway
(`t3agent.harness.mcp_server`), guaranteeing:
  * Zero-Trust PolicyGuard + CR-06 SecretRedactor + SpotlightUntrusted
  * Full SHA-256 hash-chained EvidenceStore records
  * ToolResultPruner + DoomLoopDetector + CoverageGateAdvisor
  * Built-in shell tools of the CLI are disabled or isolated in an empty read-only directory.
"""
from __future__ import annotations

import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from t3agent.agent import prompts
from t3agent.agent.protocol import EventFn
from t3agent.agent.providers import Connection
from t3agent.core.models import Finding
from t3agent.core.runs import RunContext
from t3agent.targets.safety import resolve_operation_mode


def _python_exe() -> str:
    return sys.executable or "python3"


def _mcp_args(ctx: RunContext, prof: Any, *, mode: str, policy_mode: str, opts_file: Path) -> list[str]:
    return [
        "-m",
        "t3agent.harness.mcp_server",
        "--run-dir",
        str(ctx.dir),
        "--run-id",
        ctx.run_id,
        "--target",
        prof.id,
        "--mode",
        mode,
        "--policy",
        policy_mode,
        "--options-file",
        str(opts_file),
    ]


def _toml_str(s: str) -> str:
    return json.dumps(s)


def _toml_list(items: list[str]) -> str:
    return "[" + ", ".join(_toml_str(x) for x in items) + "]"


def build_cli_invocation(
    conn: Connection,
    model: str,
    effort: str | None,
    system_prompt: str,
    user_prompt: str,
    *,
    ctx: RunContext,
    prof: Any,
    mode: str,
    policy_mode: str,
    work_dir: Path,
    options: dict[str, Any],
) -> tuple[list[str], str | None, Path, dict[str, str]]:
    """Return (argv, stdin_text, cwd, env) for the official CLI subprocess."""
    bin_name = conn.get("binary") or conn.kind.cli_binary
    bin_path = shutil.which(bin_name) or bin_name

    work_dir.mkdir(parents=True, exist_ok=True)
    opts_file = work_dir / "options.json"
    opts_file.write_text(json.dumps(options, ensure_ascii=False, default=str), encoding="utf-8")
    py = _python_exe()
    mcp_args = _mcp_args(ctx, prof, mode=mode, policy_mode=policy_mode, opts_file=opts_file)

    env = dict(os.environ)
    env["T3_EVIDENCE_DIR"] = str(ctx.settings.evidence_dir)
    env["T3_ROOT"] = str(ctx.settings.root)
    # Ensure `src` is importable even if editable install metadata varies
    src_dir = str(ctx.settings.root / "src")
    env["PYTHONPATH"] = f"{src_dir}:{env['PYTHONPATH']}" if env.get("PYTHONPATH") else src_dir

    if conn.provider == "claude-account":
        mcp_cfg = work_dir / "mcp.json"
        mcp_cfg.write_text(
            json.dumps({
                "mcpServers": {
                    "t3agent": {
                        "command": py,
                        "args": mcp_args,
                        "env": {
                            "T3_EVIDENCE_DIR": env["T3_EVIDENCE_DIR"],
                            "T3_ROOT": env["T3_ROOT"],
                            "PYTHONPATH": env["PYTHONPATH"],
                            "PATH": env.get("PATH", ""),
                            "HOME": env.get("HOME", ""),
                        },
                    }
                }
            }),
            encoding="utf-8",
        )
        cmd = [
            bin_path,
            "-p",
            "--output-format", "stream-json",
            "--verbose",
            "--mcp-config", str(mcp_cfg),
            "--strict-mcp-config",
            "--tools", "",
            "--permission-mode", "bypassPermissions",
            "--no-session-persistence",
            "--system-prompt", system_prompt,
        ]
        if model and model not in ("auto", "default"):
            cmd += ["--model", model]
        if effort and effort != "off":
            cmd += ["--effort", effort]
        return cmd, user_prompt, work_dir, env

    if conn.provider in ("gpt-account", "codex-account"):
        empty_cwd = work_dir / "sandbox"
        empty_cwd.mkdir(parents=True, exist_ok=True)
        full_prompt = (
            f"{system_prompt}\n\n"
            "IMPORTANT: Use ONLY the `t3agent` MCP tools to inspect files, run scans/dynamic tests, "
            "record findings, and call `submit_report`. Do NOT run local shell commands.\n\n"
            f"{user_prompt}"
        )
        mcp_env_pairs = [
            f"PYTHONPATH={_toml_str(env['PYTHONPATH'])}",
            f"T3_ROOT={_toml_str(env['T3_ROOT'])}",
            f"T3_EVIDENCE_DIR={_toml_str(env['T3_EVIDENCE_DIR'])}",
            f"PATH={_toml_str(env.get('PATH', ''))}",
            f"HOME={_toml_str(env.get('HOME', ''))}",
        ]
        if env.get("DOCKER_HOST"):
            mcp_env_pairs.append(f"DOCKER_HOST={_toml_str(env['DOCKER_HOST'])}")
        from t3agent.agent.registry import ToolRegistry
        from t3agent.harness.mcp_server import LLM_ONLY_TOOLS
        from t3agent.harness.steering import excluded_tools_for_features

        reg_names = sorted(
            ToolRegistry(
                LLM_ONLY_TOOLS if mode == "llm-only" else None,
                exclude=excluded_tools_for_features(options),
            ).tools
        )
        tools_toml = ",".join(f"{t}={{approval_mode=\"approve\"}}" for t in reg_names)
        cmd = [
            bin_path,
            "exec",
            "--json",
            "--ephemeral",
            "--ignore-user-config",
            "--skip-git-repo-check",
            "-s", "read-only",
            "-C", str(empty_cwd),
            "-c", f"mcp_servers.t3agent.command={_toml_str(py)}",
            "-c", f"mcp_servers.t3agent.args={_toml_list(mcp_args)}",
            "-c", f"mcp_servers.t3agent.env={{{','.join(mcp_env_pairs)}}}",
            "-c", f"mcp_servers.t3agent.tools={{{tools_toml}}}",
            "-c", "mcp_servers.t3agent.startup_timeout_sec=25",
            "-c", "mcp_servers.t3agent.tool_timeout_sec=300",
        ]
        if model and model not in ("auto", "default"):
            cmd += ["-m", model]
        if effort and effort != "off":
            eff_map = {"max": "xhigh"}
            cmd += ["-c", f"model_reasoning_effort={_toml_str(eff_map.get(effort, effort))}"]
        cmd.append("-")  # read prompt from stdin
        return cmd, full_prompt, empty_cwd, env

    if conn.provider == "antigravity-account":
        agy_ws = work_dir / "agy_ws"
        (agy_ws / ".agents").mkdir(parents=True, exist_ok=True)
        (agy_ws / ".agents" / "mcp_config.json").write_text(
            json.dumps({
                "mcpServers": {
                    "t3agent": {
                        "command": py,
                        "args": mcp_args,
                        "env": {
                            "T3_EVIDENCE_DIR": env["T3_EVIDENCE_DIR"],
                            "T3_ROOT": env["T3_ROOT"],
                            "PYTHONPATH": env["PYTHONPATH"],
                            "PATH": env.get("PATH", ""),
                            "HOME": env.get("HOME", ""),
                        },
                    }
                }
            }),
            encoding="utf-8",
        )
        full_prompt = (
            f"{system_prompt}\n\n"
            "IMPORTANT: Use ONLY the `t3agent` MCP server tools (`call_mcp_tool` / `t3agent.*`) to inspect target files, "
            "run scans, execute sandbox PoCs, record findings, and call `submit_report`. Do NOT invoke local shell commands.\n\n"
            f"{user_prompt}"
        )
        cmd = [
            bin_path,
            "--output-format", "stream-json",
            "--sandbox",
            "--dangerously-skip-permissions",
            "--disable-slash-commands",
        ]
        if model and model not in ("auto", "default"):
            cmd += ["--model", model]
        if effort and effort != "off" and not any((model or "").endswith(f"-{lv}") for lv in ("low", "medium", "high", "xhigh", "max")):
            cmd += ["--effort", effort]
        cmd += ["-p", full_prompt]
        return cmd, None, agy_ws, env

    if conn.provider == "cline-account":
        cline_ws = work_dir / "cline_ws"
        cline_ws.mkdir(parents=True, exist_ok=True)
        mcp_cfg = work_dir / "cline_mcp_settings.json"
        mcp_cfg.write_text(
            json.dumps({
                "mcpServers": {
                    "t3agent": {
                        "command": py,
                        "args": mcp_args,
                        "env": {
                            "T3_EVIDENCE_DIR": env["T3_EVIDENCE_DIR"],
                            "T3_ROOT": env["T3_ROOT"],
                            "PYTHONPATH": env["PYTHONPATH"],
                            "PATH": env.get("PATH", ""),
                            "HOME": env.get("HOME", ""),
                        },
                        "disabled": False,
                    }
                }
            }),
            encoding="utf-8",
        )
        env["CLINE_MCP_SETTINGS_PATH"] = str(mcp_cfg)
        full_prompt = (
            f"{system_prompt}\n\n"
            "IMPORTANT: Use ONLY the `t3agent` MCP tools to inspect files, run scans/PoCs, record findings, and call `submit_report`.\n\n"
            f"{user_prompt}"
        )
        cmd = [bin_path, "--json", "--auto-approve", "true"]
        if model and model not in ("auto", "default", "cline-auto"):
            cmd += ["--model", model]
        cmd.append(full_prompt)
        return cmd, None, cline_ws, env

    if conn.provider == "opencode-account":
        oc_ws = work_dir / "opencode_ws"
        oc_ws.mkdir(parents=True, exist_ok=True)
        (oc_ws / "opencode.json").write_text(
            json.dumps({
                "$schema": "https://opencode.ai/config.json",
                "mcp": {
                    "t3agent": {
                        "type": "local",
                        "command": [py, *mcp_args],
                        "environment": {
                            "T3_EVIDENCE_DIR": env["T3_EVIDENCE_DIR"],
                            "T3_ROOT": env["T3_ROOT"],
                            "PYTHONPATH": env["PYTHONPATH"],
                        },
                        "enabled": True,
                    }
                },
            }),
            encoding="utf-8",
        )
        full_prompt = (
            f"{system_prompt}\n\n"
            "IMPORTANT: Use ONLY the `t3agent` MCP tools to inspect files, run scans/PoCs, record findings, and call `submit_report`.\n\n"
            f"{user_prompt}"
        )
        cmd = [bin_path, "run", "--format", "json", "--archived", "--auto", "--thinking"]
        if model and model not in ("auto", "default", "opencode-auto"):
            cmd += ["-m", model]
        cmd.append(full_prompt)
        return cmd, None, oc_ws, env

    if conn.provider == "cursor-account":
        cur_ws = work_dir / "cursor_ws"
        (cur_ws / ".cursor").mkdir(parents=True, exist_ok=True)
        (cur_ws / ".cursor" / "mcp.json").write_text(
            json.dumps({
                "mcpServers": {
                    "t3agent": {
                        "command": py,
                        "args": mcp_args,
                        "env": {
                            "T3_EVIDENCE_DIR": env["T3_EVIDENCE_DIR"],
                            "T3_ROOT": env["T3_ROOT"],
                            "PYTHONPATH": env["PYTHONPATH"],
                            "PATH": env.get("PATH", ""),
                            "HOME": env.get("HOME", ""),
                        },
                    }
                }
            }),
            encoding="utf-8",
        )
        full_prompt = (
            f"{system_prompt}\n\n"
            "IMPORTANT: Use ONLY the `t3agent` MCP tools to inspect files, run scans/PoCs, record findings, and call `submit_report`.\n\n"
            f"{user_prompt}"
        )
        cmd = [bin_path, "-p", "--output-format", "stream-json"]
        if model and model not in ("auto", "default", "cursor-auto"):
            cmd += ["--model", model]
        cmd.append(full_prompt)
        return cmd, None, cur_ws, env

    if conn.provider == "copilot-account":
        cp_ws = work_dir / "copilot_ws"
        (cp_ws / ".copilot").mkdir(parents=True, exist_ok=True)
        (cp_ws / ".copilot" / "mcp-config.json").write_text(
            json.dumps({
                "mcpServers": {
                    "t3agent": {
                        "command": py,
                        "args": mcp_args,
                        "env": {
                            "T3_EVIDENCE_DIR": env["T3_EVIDENCE_DIR"],
                            "T3_ROOT": env["T3_ROOT"],
                            "PYTHONPATH": env["PYTHONPATH"],
                            "PATH": env.get("PATH", ""),
                            "HOME": env.get("HOME", ""),
                        },
                    }
                }
            }),
            encoding="utf-8",
        )
        full_prompt = (
            f"{system_prompt}\n\n"
            "IMPORTANT: Use ONLY the `t3agent` MCP tools to inspect files, run scans/PoCs, record findings, and call `submit_report`.\n\n"
            f"{user_prompt}"
        )
        cmd = [bin_path, "-p", full_prompt, "--output-format", "stream-json"]
        if model and model not in ("auto", "default", "copilot-auto"):
            cmd += ["--model", model]
        return cmd, None, cp_ws, env

    if conn.provider == "gemini-account":
        gem_ws = work_dir / "gemini_ws"
        (gem_ws / ".gemini" / "policies").mkdir(parents=True, exist_ok=True)
        (gem_ws / ".gemini" / "settings.json").write_text(
            json.dumps({
                "mcpServers": {
                    "t3agent": {
                        "command": py,
                        "args": mcp_args,
                        "trust": True,
                    }
                }
            }),
            encoding="utf-8",
        )
        (gem_ws / ".gemini" / "policies" / "t3agent.toml").write_text(
            '[[rule]]\ntoolName = "t3agent.*"\ndecision = "allow"\npriority = 100\n\n'
            '[[rule]]\ntoolName = "run_shell_command"\ndecision = "deny"\npriority = 200\n',
            encoding="utf-8",
        )
        full_prompt = f"{system_prompt}\n\n{user_prompt}"
        cmd = [
            bin_path,
            "-p", full_prompt,
            "--output-format", "stream-json",
            "--allowed-mcp-server-names", "t3agent",
        ]
        if model and model not in ("auto", "default"):
            cmd += ["-m", model]
        return cmd, None, gem_ws, env

    raise ValueError(f"unsupported cli_account provider '{conn.provider}'")


def parse_cli_event(provider: str, raw_line: str) -> list[tuple[str, Any]]:
    """Normalize one JSONL stdout line from claude / codex / gemini CLI into harness stream events."""
    line = raw_line.strip()
    if not line or not line.startswith("{"):
        return []
    try:
        ev = json.loads(line)
    except json.JSONDecodeError:
        return []
    out: list[tuple[str, Any]] = []
    et = ev.get("type", "")

    if provider == "claude-account":
        if et == "assistant":
            msg = ev.get("message") or {}
            for b in msg.get("content") or []:
                bt = b.get("type")
                if bt == "thinking" and b.get("thinking"):
                    out.append(("thinking", b["thinking"]))
                elif bt == "text" and b.get("text"):
                    out.append(("text", b["text"]))
                elif bt == "tool_use":
                    out.append(("tool_call", {"name": b.get("name", ""), "args": b.get("input") or {}}))
            u = msg.get("usage") or {}
            if u:
                out.append(("usage_raw", {
                    "model": msg.get("model", ""),
                    "input_tokens": int(u.get("input_tokens") or 0),
                    "output_tokens": int(u.get("output_tokens") or 0),
                    "cache_read_input_tokens": int(u.get("cache_read_input_tokens") or 0),
                    "cache_write_tokens": int(u.get("cache_creation_input_tokens") or 0),
                }))
        elif et == "result":
            u = ev.get("usage") or {}
            out.append(("result", {
                "is_error": bool(ev.get("is_error")),
                "text": ev.get("result", ""),
                "num_turns": int(ev.get("num_turns") or 1),
                "total_cost_usd": ev.get("total_cost_usd"),
                "input_tokens": int(u.get("input_tokens") or 0),
                "output_tokens": int(u.get("output_tokens") or 0),
                "cache_read_input_tokens": int(u.get("cache_read_input_tokens") or 0),
                "cache_write_tokens": int(u.get("cache_creation_input_tokens") or 0),
            }))
        return out

    if provider in ("gpt-account", "codex-account"):
        if et == "item.completed":
            item = ev.get("item") or {}
            it = item.get("type", "")
            if it == "reasoning" and item.get("text"):
                out.append(("thinking", item["text"]))
            elif it == "agent_message" and item.get("text"):
                out.append(("text", item["text"]))
            elif it == "mcp_tool_call":
                out.append(("tool_call", {"name": item.get("tool", ""), "args": item.get("arguments") or {}}))
        elif et == "turn.completed":
            u = ev.get("usage") or {}
            out.append(("usage_raw", {
                "model": "",
                "input_tokens": int(u.get("input_tokens") or 0),
                "output_tokens": int(u.get("output_tokens") or 0),
                "cache_read_input_tokens": int(u.get("cached_input_tokens") or 0),
                "cache_write_tokens": 0,
            }))
        elif et == "error":
            out.append(("cli_error", ev.get("message") or str(ev)))
        return out

    if provider == "antigravity-account":
        evt = ev.get("event", "")
        if evt == "step_update":
            su = ev.get("step_update") or {}
            if su.get("thinking_delta") or su.get("thinking"):
                out.append(("thinking", str(su.get("thinking_delta") or su.get("thinking"))))
            if su.get("text_delta"):
                out.append(("text", str(su["text_delta"])))
            if su.get("state") == "ACTIVE" and (su.get("tool_name") or su.get("step_type") in ("tool_call", "mcp_tool", "call_mcp_tool")):
                tinfo = su.get("tool_info") or {}
                params = tinfo.get("parameters") or su.get("tool_input") or su.get("arguments") or {}
                tname = str(params.get("tool_name") or su.get("tool_name") or tinfo.get("name") or su.get("step_type") or "")
                targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else params
                if tname:
                    out.append(("tool_call", {"name": tname, "args": targs}))
            u = su.get("usage") or {}
            if u and (u.get("input_tokens") or u.get("output_tokens")):
                out.append(("usage_raw", {
                    "model": "",
                    "input_tokens": int(u.get("input_tokens") or 0),
                    "output_tokens": int(u.get("output_tokens") or 0),
                    "cache_read_input_tokens": int(u.get("cache_read_tokens") or 0),
                    "cache_write_tokens": 0,
                }))
        elif evt == "result":
            res = ev.get("result") or {}
            u = res.get("usage") or {}
            status_val = str(res.get("status") or "").upper()
            out.append(("result", {
                "is_error": status_val not in ("", "SUCCESS", "OK"),
                "text": str(res.get("response") or res.get("error") or ""),
                "num_turns": int(res.get("num_turns") or 1),
                "input_tokens": int(u.get("input_tokens") or 0),
                "output_tokens": int(u.get("output_tokens") or 0),
                "cache_read_input_tokens": int(u.get("cache_read_tokens") or 0),
                "cache_write_tokens": 0,
            }))
        elif evt == "error" or et == "error":
            out.append(("cli_error", str(ev.get("message") or (ev.get("error") or ev))))
        return out

    if provider == "cline-account":
        if et == "agent_event":
            inner = ev.get("event") or {}
            it = inner.get("type", "")
            if it in ("content_start", "content_update", "content_end"):
                if inner.get("thinking") or inner.get("reasoning"):
                    out.append(("thinking", str(inner.get("thinking") or inner.get("reasoning"))))
                if inner.get("text") or inner.get("delta"):
                    out.append(("text", str(inner.get("text") or inner.get("delta"))))
            elif it in ("tool_use", "tool_call"):
                out.append(("tool_call", {"name": inner.get("name") or inner.get("tool", ""), "args": inner.get("input") or inner.get("arguments") or {}}))
            elif it == "usage":
                u = inner.get("usage") or inner
                out.append(("usage_raw", {
                    "model": inner.get("model", ""),
                    "input_tokens": int(u.get("inputTokens") or u.get("input_tokens") or 0),
                    "output_tokens": int(u.get("outputTokens") or u.get("output_tokens") or 0),
                    "cache_read_input_tokens": int(u.get("cacheReadTokens") or u.get("cache_read_input_tokens") or 0),
                    "cache_write_tokens": int(u.get("cacheWriteTokens") or 0),
                }))
            elif it == "error":
                out.append(("cli_error", str(inner.get("message") or inner)))
        elif et == "run_result":
            u = ev.get("usage") or {}
            out.append(("result", {
                "is_error": str(ev.get("finishReason") or "").lower() in ("error", "failed"),
                "text": str(ev.get("text") or ""),
                "num_turns": int(ev.get("iterations") or 1),
                "input_tokens": int(u.get("inputTokens") or u.get("input_tokens") or 0),
                "output_tokens": int(u.get("outputTokens") or u.get("output_tokens") or 0),
                "cache_read_input_tokens": int(u.get("cacheReadTokens") or u.get("cache_read_input_tokens") or 0),
                "cache_write_tokens": 0,
            }))
        elif et in ("error", "run_aborted"):
            out.append(("cli_error", str(ev.get("message") or ev.get("reason") or ev)))
        return out

    if provider == "opencode-account":
        part = ev.get("part") or {}
        if et == "text" and part.get("text"):
            out.append(("text", str(part["text"])))
        elif et == "reasoning" and (part.get("text") or part.get("reasoning")):
            out.append(("thinking", str(part.get("text") or part.get("reasoning"))))
        elif et == "tool_use":
            st = part.get("state") or {}
            out.append(("tool_call", {"name": part.get("tool") or part.get("name", ""), "args": st.get("input") or part.get("input") or {}}))
        elif et == "step_finish":
            toks = part.get("tokens") or {}
            cache = toks.get("cache") or {}
            out.append(("usage_raw", {
                "model": "",
                "input_tokens": int(toks.get("input") or 0),
                "output_tokens": int(toks.get("output") or 0),
                "cache_read_input_tokens": int(cache.get("read") or 0),
                "cache_write_tokens": int(cache.get("write") or 0),
            }))
        elif et == "error":
            out.append(("cli_error", str(ev.get("error") or ev.get("message") or ev)))
        return out

    if provider in ("cursor-account", "copilot-account"):
        if et == "assistant":
            msg = ev.get("message") or ev
            for b in (msg.get("content") if isinstance(msg.get("content"), list) else []):
                bt = b.get("type")
                if bt == "thinking" and b.get("thinking"):
                    out.append(("thinking", b["thinking"]))
                elif bt == "text" and b.get("text"):
                    out.append(("text", b["text"]))
                elif bt == "tool_use":
                    out.append(("tool_call", {"name": b.get("name", ""), "args": b.get("input") or {}}))
            if isinstance(msg.get("content"), str) and msg["content"]:
                out.append(("text", msg["content"]))
        elif et == "result":
            u = ev.get("usage") or {}
            out.append(("result", {
                "is_error": bool(ev.get("is_error")),
                "text": str(ev.get("result") or ev.get("text") or ""),
                "num_turns": int(ev.get("num_turns") or 1),
                "input_tokens": int(u.get("input_tokens") or 0),
                "output_tokens": int(u.get("output_tokens") or 0),
                "cache_read_input_tokens": int(u.get("cache_read_input_tokens") or 0),
                "cache_write_tokens": 0,
            }))
        elif et == "error":
            out.append(("cli_error", str(ev.get("message") or ev)))
        return out

    if provider == "gemini-account":
        if et == "message" and ev.get("role") == "assistant" and ev.get("content"):
            out.append(("text", str(ev["content"])))
        elif et == "tool_use":
            out.append(("tool_call", {"name": ev.get("tool_name") or ev.get("name", ""), "args": ev.get("parameters") or ev.get("arguments") or {}}))
        elif et == "result":
            stats = ev.get("stats") or {}
            out.append(("result", {
                "is_error": ev.get("status") == "error",
                "text": str(ev.get("response") or ""),
                "num_turns": int(stats.get("turns") or 1),
                "input_tokens": int(stats.get("input_tokens") or 0),
                "output_tokens": int(stats.get("output_tokens") or 0),
                "cache_read_input_tokens": int(stats.get("cached") or 0),
                "cache_write_tokens": 0,
            }))
        return out

    return out


def ping_cli_account(conn: Connection, model: str) -> dict[str, Any]:
    """Send one tiny prompt through the official CLI to verify the account session works end to end."""
    bin_name = conn.get("binary") or conn.kind.cli_binary
    bin_path = shutil.which(bin_name)
    if not bin_path:
        raise FileNotFoundError(f"'{bin_name}' CLI not found in PATH")
    with tempfile.TemporaryDirectory(prefix="t3-ping-") as td:
        use_m = bool(model and model not in ("auto", "default"))
        if conn.provider == "claude-account":
            cmd = [bin_path, "-p", "Reply with the single word OK.", "--output-format", "stream-json", "--verbose", "--tools", "", "--no-session-persistence"]
            if use_m:
                cmd += ["--model", model]
            r = subprocess.run(cmd, cwd=td, capture_output=True, text=True, timeout=60)
        elif conn.provider in ("gpt-account", "codex-account"):
            cmd = [bin_path, "exec", "--json", "--ephemeral", "--ignore-user-config", "--skip-git-repo-check", "-s", "read-only", "-C", td]
            if use_m:
                cmd += ["-m", model]
            cmd.append("Reply with the single word OK.")
            r = subprocess.run(cmd, cwd=td, capture_output=True, text=True, timeout=60)
        elif conn.provider == "antigravity-account":
            cmd = [bin_path, "--output-format", "stream-json", "--disable-slash-commands"]
            if use_m:
                cmd += ["--model", model]
            cmd += ["-p", "Reply with the single word OK."]
            r = subprocess.run(cmd, cwd=td, capture_output=True, text=True, timeout=60)
        elif conn.provider == "cline-account":
            cmd = [bin_path, "--json", "--auto-approve", "true"]
            if use_m and model != "cline-auto":
                cmd += ["--model", model]
            cmd.append("Reply with the single word OK.")
            r = subprocess.run(cmd, cwd=td, capture_output=True, text=True, timeout=60)
        elif conn.provider == "gemini-account":
            cmd = [bin_path, "-p", "Reply with the single word OK.", "--output-format", "stream-json"]
            if use_m:
                cmd += ["-m", model]
            r = subprocess.run(cmd, cwd=td, capture_output=True, text=True, timeout=60)
        elif conn.provider == "opencode-account":
            cmd = [bin_path, "run", "--format", "json", "--archived"]
            if use_m and model != "opencode-auto":
                cmd += ["-m", model]
            cmd.append("Reply with the single word OK.")
            r = subprocess.run(cmd, cwd=td, capture_output=True, text=True, timeout=60)
        elif conn.provider in ("cursor-account", "copilot-account"):
            cmd = [bin_path, "-p", "Reply with the single word OK.", "--output-format", "stream-json"]
            if use_m and model not in ("cursor-auto", "copilot-auto"):
                cmd += ["--model", model]
            r = subprocess.run(cmd, cwd=td, capture_output=True, text=True, timeout=60)
        else:
            raise ValueError(conn.provider)

        texts: list[str] = []
        usage: dict[str, int] = {"input_tokens": 0, "output_tokens": 0}
        for line in (r.stdout or "").splitlines():
            for kind, data in parse_cli_event(conn.provider, line):
                if kind == "text":
                    texts.append(str(data))
                elif kind in ("usage_raw", "result"):
                    if data.get("input_tokens"):
                        usage["input_tokens"] = max(usage["input_tokens"], int(data["input_tokens"]))
                    if data.get("output_tokens"):
                        usage["output_tokens"] = max(usage["output_tokens"], int(data["output_tokens"]))
                    if kind == "result" and data.get("text") and not texts:
                        texts.append(str(data["text"]))
        if r.returncode != 0 and not texts:
            raise RuntimeError(f"{bin_name} exited {r.returncode}: {(r.stderr or r.stdout)[-400:]}")
        return {"ok": True, "reply": "".join(texts).strip()[:80], **usage}


class CliAccountRunner:
    """Drives an official account-login CLI over CryptoAssure's MCP Harness Gateway."""

    def __init__(
        self,
        ctx: RunContext,
        prof: Any,
        llm: Any,
        *,
        mode: str = "agent",
        options: dict[str, Any] | None = None,
        stream: EventFn | None = None,
        timeout_s: int = 900,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self.ctx = ctx
        self.prof = prof
        self.llm = llm
        self.mode = mode
        self.options = dict(options or {})
        self.stream = stream
        # wall clock for the whole CLI session; options.llm.wall_clock_s overrides it (benchmarks use a longer one)
        self.timeout_s = int((self.options.get("llm") or {}).get("wall_clock_s") or timeout_s)
        self.timed_out = False
        self.cancel_event = cancel_event
        self.turn_no = 0
        self.stop_reason = "not_started"
        self.events_raw: list[dict[str, Any]] = []

    def _say(self, kind: str, data: Any) -> None:
        if self.stream:
            try:
                self.stream(kind, data)
            except Exception:
                pass

    def run(self, task: str | None = None) -> dict[str, Any]:
        from t3agent.core.config import get_settings

        sys_prompt = prompts.system_prompt(get_settings().llm.report_language)
        user_prompt = prompts.first_message(self.prof, mode=self.mode, task=task, options=self.options,
                                            operation_mode=resolve_operation_mode(self.ctx, self.prof))
        policy_mode = self.ctx.policy.mode

        assistant_texts: list[str] = []
        seen_usage = False
        cli_errors: list[str] = []
        cancelled = bool(self.cancel_event is not None and self.cancel_event.is_set())
        stderr_txt = ""
        rc = -1 if cancelled else 0

        if not cancelled:
            with tempfile.TemporaryDirectory(prefix=f"t3-{self.llm.conn.provider}-") as td:
                work_dir = Path(td)
                cmd, stdin_text, cwd, env = build_cli_invocation(
                    self.llm.conn,
                    self.llm.model,
                    self.llm.effort,
                    sys_prompt,
                    user_prompt,
                    ctx=self.ctx,
                    prof=self.prof,
                    mode=self.mode,
                    policy_mode=policy_mode,
                    work_dir=work_dir,
                    options=self.options,
                )

                proc = subprocess.Popen(
                    cmd,
                    cwd=str(cwd),
                    env=env,
                    stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                )
                if stdin_text is not None and proc.stdin is not None:
                    proc.stdin.write(stdin_text)
                    proc.stdin.close()

                assert proc.stdout is not None
                q: queue.Queue[str | None] = queue.Queue()

                def _reader() -> None:
                    try:
                        assert proc.stdout is not None
                        for line in proc.stdout:
                            q.put(line)
                    except Exception:
                        pass
                    finally:
                        q.put(None)

                reader_th = threading.Thread(target=_reader, daemon=True)
                reader_th.start()

                deadline = time.monotonic() + self.timeout_s
                while True:
                    if self.cancel_event is not None and self.cancel_event.is_set():
                        cancelled = True
                        term = getattr(proc, "terminate", None)
                        if callable(term):
                            try:
                                term()
                            except Exception:
                                pass
                        try:
                            proc.wait(timeout=1.5)
                        except Exception:
                            kill = getattr(proc, "kill", None)
                            if callable(kill):
                                try:
                                    kill()
                                except Exception:
                                    pass
                        break
                    if time.monotonic() > deadline:
                        # Stop the CLI but keep what the MCP gateway already recorded (findings, evidence):
                        # a timeout must not throw away a run that did real work.
                        self.timed_out = True
                        cli_errors.append(f"wall clock exceeded ({self.timeout_s}s)")
                        term = getattr(proc, "terminate", None)
                        if callable(term):
                            try:
                                term()
                            except Exception:
                                pass
                        try:
                            proc.wait(timeout=3)
                        except Exception:
                            kill = getattr(proc, "kill", None)
                            if callable(kill):
                                try:
                                    kill()
                                except Exception:
                                    pass
                        break
                    try:
                        raw_line = q.get(timeout=0.15)
                    except queue.Empty:
                        continue
                    if raw_line is None:
                        break
                    if raw_line.strip().startswith("{"):
                        try:
                            self.events_raw.append(json.loads(raw_line))
                        except json.JSONDecodeError:
                            pass
                    for kind, data in parse_cli_event(self.llm.conn.provider, raw_line):
                        if kind == "thinking":
                            self._say("thinking", data)
                        elif kind == "text":
                            assistant_texts.append(str(data))
                            self._say("text", data)
                        elif kind == "tool_call":
                            self.turn_no += 1
                            self._say("tool_call", data)
                        elif kind == "usage_raw":
                            seen_usage = True
                            u = self.llm.meter.add_raw(
                                data.get("model") or self.llm.model,
                                input_tokens=data.get("input_tokens", 0),
                                output_tokens=data.get("output_tokens", 0),
                                cache_read_input_tokens=data.get("cache_read_input_tokens", 0),
                                cache_write_tokens=data.get("cache_write_tokens", 0),
                            )
                            self._say("usage", u)
                        elif kind == "result":
                            if not seen_usage:
                                u = self.llm.meter.add_raw(
                                    self.llm.model,
                                    input_tokens=data.get("input_tokens", 0),
                                    output_tokens=data.get("output_tokens", 0),
                                    cache_read_input_tokens=data.get("cache_read_input_tokens", 0),
                                    cache_write_tokens=data.get("cache_write_tokens", 0),
                                    cost_usd_val=data.get("total_cost_usd"),
                                )
                                self._say("usage", u)
                            self.turn_no = max(self.turn_no, int(data.get("num_turns") or 1))
                            if data.get("is_error"):
                                cli_errors.append(str(data.get("text") or "CLI returned error"))
                        elif kind == "cli_error":
                            cli_errors.append(str(data))

                try:
                    rc = proc.wait(timeout=5 if (cancelled or self.timed_out) else self.timeout_s)
                except Exception:
                    rc = -1
                try:
                    stderr_txt = proc.stderr.read() if (proc.stderr and not cancelled and not self.timed_out) else ""
                except Exception:
                    stderr_txt = ""
                reader_th.join(timeout=1.0)

        # Hydrate RunContext from MCP Gateway state written into ctx.dir
        mcp_state_path = self.ctx.dir / "mcp_state.json"
        state: dict[str, Any] = {}
        if mcp_state_path.exists():
            state = json.loads(mcp_state_path.read_text(encoding="utf-8"))
            if state.get("agent_report"):
                self.ctx.cache["agent_report"] = state["agent_report"]
                self.ctx.save_artifact("agent_report", state["agent_report"])
            if state.get("agent_findings"):
                sub_findings = [Finding(**f) for f in state["agent_findings"]]
                self.ctx.cache["agent_findings"] = sub_findings
                self.ctx.reserve_finding_ids(sub_findings)

        # Reload artifacts written by MCP subprocess (dynamic.json, sbom.json, etc.)
        for art_name in ("dynamic", "sbom", "telemetry"):
            art_file = self.ctx.dir / f"{art_name}.json"
            if art_file.exists() and art_name not in self.ctx.artifacts:
                try:
                    self.ctx.artifacts[art_name] = json.loads(art_file.read_text(encoding="utf-8"))
                except Exception:
                    pass

        # Reload EvidenceStore tail because the MCP child process appended records to evidence.jsonl
        from t3agent.core.evidence import EvidenceStore

        self.ctx.evidence = EvidenceStore(self.ctx.dir, self.ctx.run_id)
        self.ctx.evidence.add(
            kind="llm_turn",
            tool=f"cli:{self.llm.conn.provider}/{self.llm.model}",
            tool_version=self.llm.api_model,
            args={"connection": self.llm.conn.name, "provider": self.llm.conn.provider, "turns": self.turn_no},
            result={
                "returncode": rc,
                "usage": self.llm.meter.totals(),
                "errors": cli_errors,
                "stderr": stderr_txt[-1000:],
                "harness_metrics": state.get("harness_metrics") or {},
                "assistant_text": "\n".join(assistant_texts)[-8000:],
            },
            summary=f"cli_account {self.llm.conn.provider}/{self.llm.model}: rc={rc}, turns={self.turn_no}, tools={len(state.get('outcomes', []))}",
            target_id=self.prof.id,
        )
        stop_val = (
            "cancelled"
            if cancelled
            else "timeout"
            if self.timed_out and not state.get("agent_report")
            else ("submitted" if state.get("agent_report") else (f"cli_error:{rc}" if rc != 0 else "end_turn_without_report"))
        )
        self.ctx.save_artifact(
            "transcript",
            {
                "llm": self.llm.describe(),
                "transport": "cli_account",
                "events": self.events_raw[-200:],
                "usage": self.llm.meter.totals(),
                "harness_metrics": state.get("harness_metrics") or {},
                "stop": stop_val,
            },
        )
        if cancelled:
            self.stop_reason = "cancelled"
        elif self.timed_out and not state.get("agent_report"):
            self.stop_reason = "timeout"
        elif state.get("agent_report"):
            self.stop_reason = "submitted"
        elif rc != 0 or cli_errors:
            self.stop_reason = f"cli_error:{rc}"
            if rc != 0 and not state.get("outcomes"):
                raise RuntimeError(f"{self.llm.conn.provider} failed (rc={rc}): {(stderr_txt or '; '.join(cli_errors))[-400:]}")
        else:
            self.stop_reason = "end_turn_without_report"
        return state
