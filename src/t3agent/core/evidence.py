"""Append-only, hash-chained evidence store.

Every tool invocation / observation is written as one JSON line:
    hash_i = SHA-256( canonical_json(record_i without "hash") ), record_i.prev_hash = hash_{i-1}
The raw result is stored separately (raw/E0001.json) and bound to the record through
result_sha256, so editing either the log or a raw file breaks verification.
"""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from t3agent.core.models import EvidenceRecord
from t3agent.core.util import canonical_json, now_iso, sha256_hex


class EvidenceStore:
    def __init__(self, run_dir: Path, run_id: str):
        self.run_dir = Path(run_dir)
        self.run_id = run_id
        self.path = self.run_dir / "evidence.jsonl"
        self.raw_dir = self.run_dir / "raw"
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seq, self._prev = self._load_tail()

    # -- chain helpers -------------------------------------------------
    @staticmethod
    def genesis(run_id: str) -> str:
        return sha256_hex(f"t3-genesis|{run_id}".encode())

    def _load_tail(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, self.genesis(self.run_id)
        last = None
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        if last is None:
            return 0, self.genesis(self.run_id)
        rec = json.loads(last)
        return int(rec["seq"]), rec["hash"]

    # -- write -----------------------------------------------------------
    def add(
        self,
        *,
        kind: str,
        result: Any = None,
        tool: str | None = None,
        tool_version: str | None = None,
        args: dict[str, Any] | None = None,
        summary: str = "",
        target_id: str | None = None,
    ) -> EvidenceRecord:
        raw = canonical_json(result)
        with self._lock:
            seq = self._seq + 1
            eid = f"{self.run_id}:E{seq:04d}"
            raw_name = f"E{seq:04d}.json"
            (self.raw_dir / raw_name).write_bytes(raw)
            rec: dict[str, Any] = {
                "evidence_id": eid,
                "run_id": self.run_id,
                "seq": seq,
                "ts": now_iso(),
                "kind": kind,
                "tool": tool,
                "tool_version": tool_version,
                "args": json.loads(canonical_json(args)) if args is not None else None,
                "target_id": target_id,
                "summary": summary[:2000],
                "result_sha256": sha256_hex(raw),
                "result_path": f"raw/{raw_name}",
                "prev_hash": self._prev,
            }
            rec["hash"] = sha256_hex(canonical_json(rec))
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(canonical_json(rec).decode("utf-8") + "\n")
            self._seq, self._prev = seq, rec["hash"]
            return EvidenceRecord(**rec)

    # -- read ------------------------------------------------------------
    def records(self) -> list[EvidenceRecord]:
        if not self.path.exists():
            return []
        out = []
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    out.append(EvidenceRecord(**json.loads(line)))
        return out

    def get(self, evidence_id: str) -> EvidenceRecord | None:
        for r in self.records():
            if r.evidence_id == evidence_id:
                return r
        return None

    def load_result(self, evidence_id: str) -> Any:
        rec = self.get(evidence_id)
        if rec is None:
            raise KeyError(evidence_id)
        return json.loads((self.run_dir / rec.result_path).read_bytes())

    def ids(self) -> set[str]:
        return {r.evidence_id for r in self.records()}

    # -- verify ------------------------------------------------------------
    def verify(self) -> dict[str, Any]:
        errors: list[str] = []
        prev = self.genesis(self.run_id)
        n = 0
        if not self.path.exists():
            return {"ok": True, "records": 0, "errors": [], "head": prev}
        with open(self.path, encoding="utf-8") as f:
            for lineno, line in enumerate(f, 1):
                if not line.strip():
                    continue
                n += 1
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError as e:
                    errors.append(f"line {lineno}: invalid JSON ({e})")
                    break
                claimed = rec.pop("hash", None)
                if rec.get("prev_hash") != prev:
                    errors.append(f"line {lineno}: prev_hash does not link to previous record")
                if sha256_hex(canonical_json(rec)) != claimed:
                    errors.append(f"line {lineno}: record hash mismatch (record edited)")
                raw_path = self.run_dir / rec.get("result_path", "")
                if not raw_path.exists():
                    errors.append(f"line {lineno}: raw result missing ({rec.get('result_path')})")
                elif sha256_hex(raw_path.read_bytes()) != rec.get("result_sha256"):
                    errors.append(f"line {lineno}: raw result hash mismatch ({rec.get('result_path')})")
                prev = claimed or ""
        return {"ok": not errors, "records": n, "errors": errors, "head": prev}
