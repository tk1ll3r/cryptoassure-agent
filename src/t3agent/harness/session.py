"""Append-only SessionLog + live SessionSurface projection (modeled after dsh-session).

Why two layers?
  1. SessionLog (`evidence/<run_id>/session.jsonl`) is strictly append-only and flushed after
     every event. It powers crash recovery (`t3 agent resume <run_id>`) and audit replay without
     ever mutating or losing raw turns.
  2. SessionSurface holds the model-visible list of CanonicalMessages. It supports tail `append`
     (keeping KV-cache prefixes warm) and surgical `replace` (used by ToolResultPruner and
     PrefixCompactor to trim bloated older tool outputs or fold history into a checkpoint).
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from t3agent.agent.protocol import CanonicalMessage, part_to_dict
from t3agent.core.util import now_iso


@dataclass
class SurfaceNode:
    seq: int
    message: CanonicalMessage
    turn_no: int = 0
    pinned: bool = False  # never pruned/compacted (e.g. initial user task or checkpoint)
    pruned: bool = False


class SessionLog:
    """Durable append-only JSONL event log for one agent run."""

    def __init__(self, run_dir: Path, run_id: str) -> None:
        self.run_dir = Path(run_dir)
        self.run_id = run_id
        self.path = self.run_dir / "session.jsonl"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self._seq = self._count_existing()

    def _count_existing(self) -> int:
        if not self.path.exists():
            return 0
        n = 0
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    n += 1
        return n

    def append(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        self._seq += 1
        rec = {"seq": self._seq, "ts": now_iso(), "run_id": self.run_id, "type": event_type, "payload": payload}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
        return rec

    def read_all(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        out = []
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out


class SessionSurface:
    """Live model-visible message projection supporting append and surgical replace."""

    def __init__(self, log: SessionLog | None = None) -> None:
        self.log = log
        self.nodes: list[SurfaceNode] = []
        self._seq = 0
        self.stats: dict[str, int] = {
            "pruned_blocks": 0,
            "pruned_chars": 0,
            "compactions": 0,
        }

    def append(
        self,
        role: Literal["user", "assistant"],
        content: Any,
        *,
        turn_no: int = 0,
        pinned: bool = False,
        meta: dict[str, Any] | None = None,
    ) -> SurfaceNode:
        self._seq += 1
        msg = CanonicalMessage(role=role, content=content, seq=self._seq, meta=dict(meta or {}))
        node = SurfaceNode(seq=self._seq, message=msg, turn_no=turn_no, pinned=pinned)
        self.nodes.append(node)
        if self.log is not None:
            self.log.append(
                f"message/{role}",
                {"turn_no": turn_no, "pinned": pinned, "message": msg.to_json_dict()},
            )
        return node

    def replace_node_content(self, index: int, new_content: Any, *, reason: str = "prune", saved_chars: int = 0) -> None:
        node = self.nodes[index]
        node.message.content = new_content
        node.pruned = True
        self.stats["pruned_blocks"] += 1
        self.stats["pruned_chars"] += max(0, saved_chars)
        if self.log is not None:
            self.log.append(
                "compaction/prune",
                {"node_seq": node.seq, "turn_no": node.turn_no, "reason": reason, "saved_chars": saved_chars},
            )

    def replace_slice(self, start: int, end: int, replacement: list[SurfaceNode], *, summary_meta: dict[str, Any] | None = None) -> None:
        """Replace nodes[start:end] with compacted checkpoint node(s) on the live surface."""
        old_seqs = [n.seq for n in self.nodes[start:end]]
        self.nodes[start:end] = replacement
        self.stats["compactions"] += 1
        if self.log is not None:
            self.log.append(
                "compaction/summary",
                {
                    "replaced_seqs": old_seqs,
                    "new_messages": [n.message.to_json_dict() for n in replacement],
                    **(summary_meta or {}),
                },
            )

    def to_messages(self) -> list[dict[str, Any]]:
        return [n.message.to_wire_dict() for n in self.nodes]

    def estimate_chars(self) -> int:
        total = 0
        for n in self.nodes:
            c = n.message.content
            if isinstance(c, str):
                total += len(c)
            elif isinstance(c, list):
                for b in c:
                    total += len(json.dumps(part_to_dict(b), default=str, ensure_ascii=False))
        return total

    def estimate_tokens(self, system: str = "", tools: list[dict[str, Any]] | None = None) -> int:
        """Fast provider-independent token estimate (~3.6 chars/token for code + JSON)."""
        chars = self.estimate_chars() + len(system)
        if tools:
            chars += len(json.dumps(tools, default=str))
        return max(1, int(chars / 3.6))

    def snapshot(self) -> dict[str, Any]:
        return {
            "seq": self._seq,
            "stats": dict(self.stats),
            "nodes": [
                {"seq": n.seq, "turn_no": n.turn_no, "pinned": n.pinned, "pruned": n.pruned, "message": n.message.to_json_dict()}
                for n in self.nodes
            ],
        }

    @classmethod
    def from_snapshot(cls, snap: dict[str, Any], log: SessionLog | None = None) -> "SessionSurface":
        surf = cls(log=log)
        surf._seq = int(snap.get("seq", 0))
        surf.stats.update(snap.get("stats") or {})
        for raw in snap.get("nodes") or []:
            msg = CanonicalMessage.from_json_dict(raw["message"])
            surf.nodes.append(
                SurfaceNode(
                    seq=int(raw.get("seq", msg.seq)),
                    message=msg,
                    turn_no=int(raw.get("turn_no", 0)),
                    pinned=bool(raw.get("pinned", False)),
                    pruned=bool(raw.get("pruned", False)),
                )
            )
        return surf

    @classmethod
    def replay_log(cls, log: SessionLog) -> "SessionSurface":
        """Reconstruct surface from an append-only session.jsonl if no snapshot exists."""
        surf = cls(log=None)
        for ev in log.read_all():
            et = ev.get("type", "")
            pl = ev.get("payload") or {}
            if et in ("message/user", "message/assistant"):
                msg = CanonicalMessage.from_json_dict(pl["message"])
                surf._seq = max(surf._seq, msg.seq)
                surf.nodes.append(SurfaceNode(seq=msg.seq, message=msg, turn_no=int(pl.get("turn_no", 0)), pinned=bool(pl.get("pinned", False))))
            elif et == "compaction/summary":
                rep_seqs = set(pl.get("replaced_seqs") or [])
                idxs = [i for i, n in enumerate(surf.nodes) if n.seq in rep_seqs]
                if idxs:
                    new_nodes = [
                        SurfaceNode(seq=m.get("seq", 0), message=CanonicalMessage.from_json_dict(m), pinned=True)
                        for m in (pl.get("new_messages") or [])
                    ]
                    surf.nodes[min(idxs) : max(idxs) + 1] = new_nodes
                    surf.stats["compactions"] += 1
        surf.log = log
        return surf
