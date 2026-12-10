"""Run the project's own Semgrep rules (offline, metrics off) and normalize the results."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from t3agent.targets.profile import TargetProfile

RULES_DIR = Path(__file__).parent / "rules"
LANG_EXT = {
    "python": {".py"},
    "c": {".c", ".h"},
    "cpp": {".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".h"},
    "java": {".java"},
}
LANG_RULES = {"python": "python.yaml", "c": "c_cpp.yaml", "cpp": "c_cpp.yaml", "java": "java.yaml"}


def semgrep_bin() -> str | None:
    cand = Path(sys.executable).parent / "semgrep"
    if cand.exists():
        return str(cand)
    return shutil.which("semgrep")


def semgrep_version() -> str | None:
    b = semgrep_bin()
    if not b:
        return None
    try:
        return subprocess.run([b, "--version"], capture_output=True, text=True, timeout=60).stdout.strip()
    except Exception:
        return None


def rule_files(languages: list[str]) -> list[Path]:
    out: list[Path] = []
    for lang in languages:
        f = RULES_DIR / LANG_RULES.get(lang, "")
        if f.is_file() and f not in out:
            out.append(f)
    return out


def load_rule_meta() -> dict[str, dict[str, Any]]:
    import yaml

    meta: dict[str, dict[str, Any]] = {}
    for f in sorted(RULES_DIR.glob("*.yaml")):
        for r in (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("rules", []):
            meta[r["id"]] = {**(r.get("metadata") or {}), "message": r.get("message", ""), "severity": r.get("severity"), "languages": r.get("languages")}
    return meta


def collect_files(profile: TargetProfile, languages: list[str] | None = None) -> list[Path]:
    langs = languages or (profile.source.languages if profile.source else [])
    exts = set().union(*(LANG_EXT.get(l, set()) for l in langs)) if langs else set()
    return [p for p in profile.iter_source_files() if p.suffix.lower() in exts]


def _read_line(path: Path, line: int, context: int = 0) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    lo, hi = max(0, line - 1 - context), min(len(lines), line + context)
    return "\n".join(lines[lo:hi])


def run_semgrep(files: list[Path], rules: list[Path], *, timeout_per_file: int = 20, jobs: int = 2, batch: int = 400) -> dict[str, Any]:
    b = semgrep_bin()
    if not b:
        return {"ok": False, "error": "semgrep not installed (pip install semgrep)", "results": [], "errors": []}
    if not files or not rules:
        return {"ok": True, "results": [], "errors": [], "files_scanned": 0}
    env = {**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"}
    results: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for i in range(0, len(files), batch):
        chunk = files[i : i + batch]
        cmd = [b, "scan", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--quiet", "--json", "--timeout", str(timeout_per_file), "--jobs", str(jobs), "--max-target-bytes", "2000000"]
        for r in rules:
            cmd += ["--config", str(r)]
        cmd += [str(f) for f in chunk]
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=1800)
        try:
            data = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            errors.append({"type": "output", "message": (proc.stderr or proc.stdout)[-2000:]})
            continue
        results += data.get("results", [])
        for e in data.get("errors", []):
            et = e.get("type")
            errors.append({"type": et[0] if isinstance(et, list) else et, "message": str(e.get("message"))[:300], "path": e.get("path")})
    return {"ok": True, "results": results, "errors": errors, "files_scanned": len(files)}


def static_scan(profile: TargetProfile, languages: list[str] | None = None, rules: list[str] | None = None) -> dict[str, Any]:
    """Scan the target's source with the project's rules; return normalized findings."""
    langs = languages or (profile.source.languages if profile.source else [])
    files = collect_files(profile, langs)
    rfiles = [RULES_DIR / r for r in rules] if rules else rule_files(langs)
    raw = run_semgrep(files, rfiles)
    meta = load_rule_meta()
    findings = []
    seen = set()
    for r in raw.get("results", []):
        rid = r["check_id"].split(".", r["check_id"].count(".") - 2)[-1] if r["check_id"].count(".") > 2 else r["check_id"]
        # semgrep prefixes rule ids with the config path; keep the t3.* suffix
        if "t3." in r["check_id"]:
            rid = r["check_id"][r["check_id"].index("t3.") :]
        m = meta.get(rid, {})
        path = Path(r["path"]) if os.path.isabs(r["path"]) else Path(os.getcwd()) / r["path"]
        line = int(r["start"]["line"])
        key = (rid, str(path), line)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            {
                "rule_id": rid,
                "weakness": m.get("weakness"),
                "cwe": m.get("cwe"),
                "confidence": m.get("confidence", "medium"),
                "track": m.get("track", "B"),
                "severity": r.get("extra", {}).get("severity"),
                "message": r.get("extra", {}).get("message") or m.get("message"),
                "file": str(path),
                "line": line,
                "end_line": int(r["end"]["line"]),
                "snippet": _read_line(path, line, 0)[:300],
                "context": profile.context_for(path),
            }
        )
    findings.sort(key=lambda f: (f["file"], f["line"], f["rule_id"]))
    return {
        "tool": "semgrep",
        "tool_version": semgrep_version(),
        "rules": [str(p.name) for p in rfiles],
        "files_scanned": raw.get("files_scanned", 0),
        "n_findings": len(findings),
        "findings": findings,
        "errors": raw.get("errors", [])[:50],
        "error": raw.get("error"),
    }
