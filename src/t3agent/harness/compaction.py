"""Two-tier context compaction modeled after deepseek-ai/deepseek-harness.

Tier 1 — ToolResultPruner (zero-LLM, deterministic):
  Trims oversized tool outputs older than `keep_recent_turns` on SessionSurface while preserving
  head + tail + exact `evidence_id` pointer so the agent can re-hydrate any slice via `read_evidence`.
  The raw EvidenceStore and SessionLog are NEVER altered.

Tier 2 — PrefixCompactor (KV-cache-friendly LLM summarization):
  Triggered when estimated tokens exceed `trigger_ratio` of the model's context window (or after
  a ContextLengthError). Sends a prefix-extending summary prompt appended to the warm conversation
  so provider KV-caches hit on the existing prefix, then folds older turns into a structured
  <ASSESSMENT_CHECKPOINT> node on SessionSurface.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from t3agent.agent.protocol import CanonicalMessage, part_to_dict
from t3agent.harness.session import SessionSurface, SurfaceNode

EVIDENCE_ID_RE = re.compile(r"\bR\d{8}-\d{6}-[a-f0-9]{4}:E\d{4}\b")

PROTECTED_TOOLS = {"record_finding", "submit_report", "cwe_lookup", "plan_dynamic_suite", "get_requirements"}

COMPACT_PROMPT = (
    "Context window budget reached. Summarize ALL work completed so far into a compact, "
    "high-signal <ASSESSMENT_CHECKPOINT> so we can continue seamlessly without losing any verified evidence.\n"
    "Include EXACTly:\n"
    "1. Target interfaces checked vs still unchecked.\n"
    "2. Key files inspected (path + line numbers).\n"
    "3. Confirmed findings & exact evidence_ids (R...:E....) already established.\n"
    "4. Open hypotheses & exact next tool calls needed before submit_report.\n"
    "Do NOT call any tools in this turn; respond only with the <ASSESSMENT_CHECKPOINT> summary."
)


def prune_single_text(
    text: str,
    *,
    threshold_chars: int = 3000,
    head_chars: int = 900,
    tail_chars: int = 500,
    evidence_id: str | None = None,
) -> tuple[str, int]:
    """Prune one oversized tool payload into head + tail + evidence pointer. Returns (new_text, saved_chars)."""
    if len(text) <= threshold_chars:
        return text, 0
    if not evidence_id:
        m = EVIDENCE_ID_RE.search(text[:1000])
        evidence_id = m.group(0) if m else None
    keep_head = text[:head_chars].rstrip()
    keep_tail = text[-tail_chars:].lstrip() if tail_chars > 0 else ""
    omitted = max(0, len(text) - len(keep_head) - len(keep_tail))
    ptr = f'call read_evidence(evidence_id="{evidence_id}") to inspect full output' if evidence_id else "full output preserved in EvidenceStore"
    notice = f"\n... [pruned {omitted:,} chars by CryptoAssure harness; {ptr}] ...\n"
    pruned = keep_head + notice + keep_tail
    saved = max(0, len(text) - len(pruned))
    return (pruned, saved) if saved > 200 else (text, 0)


@dataclass
class ToolResultPruner:
    """Tier-1 pruner: trims older verbose tool_result blocks on SessionSurface (0 LLM cost)."""

    threshold_chars: int = 3000
    head_chars: int = 900
    tail_chars: int = 500
    keep_recent_turns: int = 4

    def prune_surface(self, surface: SessionSurface, current_turn: int) -> dict[str, int]:
        cutoff_turn = current_turn - self.keep_recent_turns
        if cutoff_turn <= 0:
            return {"pruned_blocks": 0, "saved_chars": 0}

        tool_names: dict[str, str] = {}
        for node in surface.nodes:
            if node.message.role == "assistant" and isinstance(node.message.content, list):
                for b in node.message.content:
                    d = part_to_dict(b)
                    if d.get("type") == "tool_use" and d.get("id"):
                        tool_names[str(d["id"])] = str(d.get("name", ""))

        pruned_blocks = 0
        saved_total = 0
        for idx, node in enumerate(surface.nodes):
            if node.pinned or node.pruned or node.turn_no > cutoff_turn:
                continue
            if node.message.role != "user" or not isinstance(node.message.content, list):
                continue
            changed = False
            new_blocks = []
            node_saved = 0
            for b in node.message.content:
                d = part_to_dict(b)
                if d.get("type") == "tool_result" and not d.get("is_error"):
                    tname = tool_names.get(str(d.get("tool_use_id", "")), "")
                    content_str = str(d.get("content", ""))
                    if tname not in PROTECTED_TOOLS and len(content_str) > self.threshold_chars:
                        ev_id = None
                        try:
                            parsed = json.loads(content_str)
                            if isinstance(parsed, dict):
                                ev_id = parsed.get("evidence_id")
                        except Exception:
                            pass
                        trimmed, saved = prune_single_text(
                            content_str,
                            threshold_chars=self.threshold_chars,
                            head_chars=self.head_chars,
                            tail_chars=self.tail_chars,
                            evidence_id=ev_id,
                        )
                        if saved > 0:
                            d = {**d, "content": trimmed}
                            changed = True
                            pruned_blocks += 1
                            node_saved += saved
                new_blocks.append(d)
            if changed:
                surface.replace_node_content(idx, new_blocks, reason="tool_result_pruner", saved_chars=node_saved)
                saved_total += node_saved
        return {"pruned_blocks": pruned_blocks, "saved_chars": saved_total}


@dataclass
class PrefixCompactor:
    """Tier-2 compactor: folds older turns via a KV-cache-preserving prefix-extension summary."""

    trigger_ratio: float = 0.72
    keep_tail_nodes: int = 4  # keep last 2 assistant+user pairs verbatim

    def should_compact(self, surface: SessionSurface, context_window: int, system: str = "", tools: list[dict[str, Any]] | None = None) -> bool:
        if len(surface.nodes) <= self.keep_tail_nodes + 2:
            return False
        est = surface.estimate_tokens(system=system, tools=tools)
        return est >= int(context_window * self.trigger_ratio)

    def compact(self, surface: SessionSurface, llm: Any, system: str, tools: list[dict[str, Any]], *, force: bool = False) -> dict[str, Any] | None:
        if len(surface.nodes) <= self.keep_tail_nodes + 1:
            return None
        if not force and not self.should_compact(surface, getattr(llm, "context_window", 128_000), system, tools):
            return None

        tail_start = max(1, len(surface.nodes) - self.keep_tail_nodes)
        while tail_start > 1 and _starts_with_tool_result(surface.nodes[tail_start]):
            tail_start -= 1
        if tail_start <= 1:
            return None

        before_tokens = surface.estimate_tokens(system=system, tools=tools)
        compact_messages = surface.to_messages() + [{"role": "user", "content": COMPACT_PROMPT}]
        summary_text = ""
        try:
            resp = llm.turn(system, [], compact_messages)
            for b in getattr(resp, "content", []) or []:
                d = part_to_dict(b)
                if d.get("type") == "text":
                    summary_text += str(d.get("text", ""))
        except Exception as e:
            summary_text = _deterministic_checkpoint(surface.nodes[1:tail_start], note=f"fallback checkpoint ({type(e).__name__})")

        summary_text = summary_text.strip() or _deterministic_checkpoint(surface.nodes[1:tail_start])
        surface._seq += 1
        ck_msg = CanonicalMessage(
            role="user",
            content=f"<ASSESSMENT_CHECKPOINT>\n{summary_text}\n</ASSESSMENT_CHECKPOINT>\nContinue the assessment from this checkpoint.",
            seq=surface._seq,
            meta={"compacted": True},
        )
        ck_node = SurfaceNode(seq=surface._seq, message=ck_msg, turn_no=surface.nodes[tail_start - 1].turn_no, pinned=True)
        surface.replace_slice(1, tail_start, [ck_node], summary_meta={"before_tokens": before_tokens})
        after_tokens = surface.estimate_tokens(system=system, tools=tools)
        return {"before_tokens": before_tokens, "after_tokens": after_tokens, "saved_tokens": max(0, before_tokens - after_tokens)}


def _starts_with_tool_result(node: SurfaceNode) -> bool:
    c = node.message.content
    return node.message.role == "user" and isinstance(c, list) and any(part_to_dict(b).get("type") == "tool_result" for b in c)


def _deterministic_checkpoint(nodes: list[SurfaceNode], note: str = "") -> str:
    tools_called: list[str] = []
    ev_ids: list[str] = []
    for n in nodes:
        c = n.message.content
        if isinstance(c, list):
            for b in c:
                d = part_to_dict(b)
                if d.get("type") == "tool_use" and d.get("name"):
                    tools_called.append(str(d["name"]))
                elif d.get("type") == "tool_result":
                    ev_ids.extend(EVIDENCE_ID_RE.findall(str(d.get("content", ""))))
    uniq_ev = list(dict.fromkeys(ev_ids))[:40]
    lines = [f"Compacted {len(nodes)} earlier messages ({note or 'deterministic summary'})."]
    lines.append(f"Tools already run: {', '.join(dict.fromkeys(tools_called)) or 'none'}.")
    if uniq_ev:
        lines.append(f"Evidence IDs recorded (use read_evidence if needed): {', '.join(uniq_ev)}.")
    return "\n".join(lines)
