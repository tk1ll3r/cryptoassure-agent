"""Run context (one scan / hunt / eval execution) and the SQLite run index."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Callable

from t3agent import __version__
from t3agent.core.config import Settings, get_settings
from t3agent.core.evidence import EvidenceStore
from t3agent.core.models import Finding, GateVerdict, RunManifest
from t3agent.core.policy import Policy, default_policy
from t3agent.core.util import canonical_json, new_run_id, now_iso, read_json, sha256_hex, write_json


class RunIndex:
    """Small SQLite index of runs so the dashboard can list them quickly."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.execute(
                """CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY, created_at TEXT, finished_at TEXT,
                    target_id TEXT, mode TEXT, status TEXT, gate TEXT,
                    n_findings INTEGER DEFAULT 0, n_evidence INTEGER DEFAULT 0,
                    summary TEXT)"""
            )

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path, timeout=10)
        c.row_factory = sqlite3.Row
        return c

    def upsert(self, run_id: str, **fields: Any) -> None:
        cols = ["run_id"] + list(fields)
        vals = [run_id] + [json.dumps(v) if isinstance(v, (dict, list)) else v for v in fields.values()]
        placeholders = ",".join("?" for _ in cols)
        updates = ",".join(f"{k}=excluded.{k}" for k in fields)
        sql = f"INSERT INTO runs ({','.join(cols)}) VALUES ({placeholders})"
        if updates:
            sql += f" ON CONFLICT(run_id) DO UPDATE SET {updates}"
        with self._conn() as c:
            c.execute(sql, vals)

    def list(self, limit: int = 100, target_id: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT * FROM runs"
        args: list[Any] = []
        if target_id:
            q += " WHERE target_id=?"
            args.append(target_id)
        q += " ORDER BY created_at DESC LIMIT ?"
        args.append(limit)
        with self._conn() as c:
            rows = [dict(r) for r in c.execute(q, args)]
        for r in rows:
            if r.get("summary"):
                try:
                    r["summary"] = json.loads(r["summary"])
                except Exception:
                    pass
        return rows

    def get(self, run_id: str) -> dict[str, Any] | None:
        with self._conn() as c:
            r = c.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if not r:
            return None
        row = dict(r)
        if row.get("summary") and isinstance(row["summary"], str):
            try:
                row["summary"] = json.loads(row["summary"])
            except Exception:
                pass
        return row


ProgressFn = Callable[[dict[str, Any]], None]


class RunContext:
    """Holds everything one execution writes: evidence, findings, progress, manifest."""

    def __init__(
        self,
        target_id: str,
        mode: str,
        *,
        settings: Settings | None = None,
        policy: Policy | None = None,
        run_id: str | None = None,
        progress: ProgressFn | None = None,
        options: dict[str, Any] | None = None,
    ):
        self.settings = settings or get_settings()
        self.policy = policy or default_policy()
        self.run_id = run_id or new_run_id()
        self.dir = self.settings.evidence_dir / self.run_id
        self.dir.mkdir(parents=True, exist_ok=True)
        self.evidence = EvidenceStore(self.dir, self.run_id)
        self.findings: list[Finding] = []
        self.cache: dict[str, Any] = {}  # per-run scratch shared by tools (e.g. dynamic test samples)
        self.artifacts: dict[str, Any] = {}  # structured outputs saved next to the evidence (sbom, tests, ...)
        self._flock = threading.Lock()
        self._fseq = 0
        self._progress_fn = progress
        self._plock = threading.Lock()
        cfg_file = self.settings.root / "configs" / "agent.yaml"
        self.manifest = RunManifest(
            run_id=self.run_id,
            created_at=now_iso(),
            target_id=target_id,
            mode=mode,
            policy_mode=self.policy.mode,
            config_sha256=sha256_hex(cfg_file.read_bytes()) if cfg_file.exists() else None,
            tool_versions={"t3agent": __version__},
            options=options or {},
        )
        self.index = RunIndex(self.settings.evidence_dir / "runs.db")
        self.index.upsert(
            self.run_id,
            created_at=self.manifest.created_at,
            target_id=target_id,
            mode=mode,
            status="running",
        )
        self.save_manifest()

    # -- findings -----------------------------------------------------------
    def new_finding_id(self) -> str:
        with self._flock:
            self._fseq += 1
            return f"{self.run_id}:F{self._fseq:03d}"

    def reserve_finding_ids(self, findings: list[Finding]) -> None:
        """Keep generated finding ids unique when findings arrive from an MCP subprocess."""
        for finding in findings:
            suffix = str(finding.finding_id).rsplit(":F", 1)[-1]
            if suffix.isdigit():
                with self._flock:
                    self._fseq = max(self._fseq, int(suffix))

    def add_finding(self, f: Finding) -> Finding:
        with self._flock:
            self.findings.append(f)
        self.emit("finding", f.title, finding_id=f.finding_id, severity=str(f.severity.value), cwe=f.cwe.id if f.cwe else None)
        return f

    # -- progress -------------------------------------------------------------
    def emit(self, stage: str, message: str, **data: Any) -> None:
        ev = {"ts": now_iso(), "stage": stage, "message": message, **data}
        with self._plock:
            with open(self.dir / "progress.jsonl", "a", encoding="utf-8") as f:
                f.write(canonical_json(ev).decode() + "\n")
        if self._progress_fn:
            try:
                self._progress_fn(ev)
            except Exception:
                pass

    # -- persistence -------------------------------------------------------
    def save_manifest(self) -> None:
        write_json(self.dir / "manifest.json", self.manifest)

    def save_findings(self) -> None:
        write_json(self.dir / "findings.json", [f.model_dump(mode="json") for f in self.findings])

    def save_artifact(self, name: str, data: Any) -> None:
        self.artifacts[name] = data
        write_json(self.dir / f"{name}.json", data)

    def finish(self, status: str = "done", gate: GateVerdict | None = None, summary: dict[str, Any] | None = None) -> None:
        self.manifest.status = status
        self.manifest.finished_at = now_iso()
        if gate is not None:
            self.manifest.gate = gate
        self.save_findings()
        self.save_manifest()
        sev: dict[str, int] = {}
        for f in self.findings:
            sev[f.severity.value] = sev.get(f.severity.value, 0) + 1
        self.index.upsert(
            self.run_id,
            finished_at=self.manifest.finished_at,
            status=status,
            gate=gate.verdict if gate else None,
            n_findings=len(self.findings),
            n_evidence=len(self.evidence.records()),
            summary={"severity": sev, **(summary or {})},
        )
        self.emit("done", f"run {status}", gate=gate.verdict if gate else None)


def load_run(run_id: str, settings: Settings | None = None) -> dict[str, Any]:
    """Load a finished (or running) run from disk for reports / dashboard."""
    settings = settings or get_settings()
    d = settings.evidence_dir / run_id
    if not d.exists():
        raise FileNotFoundError(run_id)
    out: dict[str, Any] = {"run_id": run_id, "dir": d}
    out["manifest"] = read_json(d / "manifest.json") if (d / "manifest.json").exists() else {}
    out["findings"] = read_json(d / "findings.json") if (d / "findings.json").exists() else []
    out["evidence"] = [r.model_dump() for r in EvidenceStore(d, run_id).records()]
    prog = d / "progress.jsonl"
    out["progress"] = [json.loads(x) for x in prog.read_text(encoding="utf-8").splitlines() if x.strip()] if prog.exists() else []
    for extra in ("transcript.json", "hunt.json", "remediation.json", "sbom.json", "dynamic.json", "coverage.json", "vulnintel.json", "retest.json", "agent.json"):
        p = d / extra
        if p.exists():
            out[extra.split(".")[0]] = read_json(p)
    return out
