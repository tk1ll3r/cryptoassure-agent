"""Materialize the crypto-CVE corpus: pinned vulnerable/fixed trees plus line-level ground truth.

For every case the vulnerable (and, where one exists, fixed) source tree is exported into
``workspace/bench/cve/<id>/{vuln,fixed}`` without any ``.git`` directory, so an agent auditing the
tree cannot read history, tags or the fix. Ground truth is computed from the diff between the two
trees before history is thrown away.
"""
from __future__ import annotations

import ast
import difflib
import hashlib
import io
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

import yaml

from t3agent.core.config import get_settings

CASES_FILE = Path(__file__).with_name("cases.yaml")
TEST_PARTS = {"test", "tests", "testing", "doc", "docs"}
_C_FUNC = re.compile(r"^(?!\s)(?!(?:if|for|while|switch|return|else|do|case|typedef|struct|enum|union|#)\b)[\w\s\*&:<>,~\[\]]*?\b(?P<name>[A-Za-z_~][\w:~]*)\s*\([^;]*$")


# ------------------------------------------------------------------ cases
def load_corpus() -> dict[str, Any]:
    return yaml.safe_load(CASES_FILE.read_text(encoding="utf-8")) or {}


def load_cases(select: str | list[str] | None = None) -> list[dict[str, Any]]:
    cases = load_corpus().get("cases") or []
    if not select or select == "all":
        return cases
    want = select if isinstance(select, list) else [s.strip() for s in select.split(",") if s.strip()]
    out = []
    for w in want:
        if w in ("dev", "held"):
            out += [c for c in cases if c.get("split") == w and c not in out]
        elif re.fullmatch(r"tier[1234]", w):
            out += [c for c in cases if c.get("tier") == int(w[-1]) and c not in out]
        else:
            out += [c for c in cases if c["id"] == w.upper() and c not in out]
    return out


def family(case: dict[str, Any]) -> list[str]:
    fams = load_corpus().get("families") or {}
    return list(fams.get(case.get("family"), []))


def bench_dir() -> Path:
    return get_settings().root / "workspace" / "bench" / "cve"


def case_dir(case_id: str) -> Path:
    return bench_dir() / case_id


# ------------------------------------------------------------------ git helpers
def _git(*args: str, cwd: Path, timeout: int = 900) -> str:
    p = subprocess.run(["git", "-c", "advice.detachedHead=false", *args], cwd=str(cwd), capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:3])} failed: {p.stderr.strip()[-500:]}")
    return p.stdout


def _fetch_commit(repo: Path, ref: str) -> str:
    """Shallow-fetch one ref (full SHA or tag) and return its commit SHA."""
    _git("fetch", "--depth", "1", "--filter=blob:none", "--no-tags", "origin", ref, cwd=repo)
    return _git("rev-parse", "FETCH_HEAD^{commit}", cwd=repo).strip()


def _export(repo: Path, commit: str, dest: Path, sparse: list[str] | None) -> None:
    if sparse:
        _git("sparse-checkout", "set", "--no-cone", *[("/" + s.strip("/") + ("/" if "." not in Path(s).name else "")) for s in sparse], cwd=repo)
    _git("checkout", "--detach", "-f", commit, cwd=repo)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(repo, dest, ignore=shutil.ignore_patterns(".git"), symlinks=True)


def _diff_hunks_git(repo: Path, a: str, b: str, paths: list[str]) -> list[dict[str, Any]]:
    out = _git("diff", "-U0", "--no-color", a, b, "--", *paths, cwd=repo)
    return _parse_unified(out)


def _parse_unified(text: str) -> list[dict[str, Any]]:
    hunks: list[dict[str, Any]] = []
    cur_file: str | None = None
    for line in text.splitlines():
        if line.startswith("--- "):
            p = line[4:].strip()
            cur_file = None if p == "/dev/null" else re.sub(r"^a/", "", p)
        m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
        if m and cur_file:
            start, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
            if count == 0:  # pure insertion after line `start`: the gap is the location
                hunks.append({"file": cur_file, "start": max(1, start), "end": start + 1, "kind": "insert"})
            else:
                hunks.append({"file": cur_file, "start": start, "end": start + count - 1, "kind": "change"})
    return hunks


def _diff_hunks_files(vuln_root: Path, fixed_root: Path, paths: list[str]) -> list[dict[str, Any]]:
    hunks: list[dict[str, Any]] = []
    for rel in paths:
        a, b = vuln_root / rel, fixed_root / rel
        if not a.exists():
            continue
        al = a.read_text(encoding="utf-8", errors="replace").splitlines()
        bl = b.read_text(encoding="utf-8", errors="replace").splitlines() if b.exists() else []
        for tag, i1, i2, _j1, _j2 in difflib.SequenceMatcher(None, al, bl, autojunk=False).get_opcodes():
            if tag in ("replace", "delete"):
                hunks.append({"file": rel, "start": i1 + 1, "end": i2, "kind": "change"})
            elif tag == "insert":
                hunks.append({"file": rel, "start": max(1, i1), "end": i1 + 1, "kind": "insert"})
    return hunks


# ------------------------------------------------------------------ functions
def enclosing_function(path: Path, line: int) -> str | None:
    """Name of the function or method that contains `line` (Python via ast, Go/JS/Rust/C/C++ by span heuristic)."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if path.suffix == ".py":
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return None
        best: tuple[int, str] | None = None
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                end = getattr(node, "end_lineno", node.lineno)
                if node.lineno <= line <= end and (best is None or node.lineno > best[0]):
                    best = (node.lineno, node.name)
        return best[1] if best else None
    if path.suffix.lower() in {".go", ".js", ".ts", ".mjs", ".cjs", ".rs"}:
        from t3agent.targets.hotspots import function_spans

        best_span: tuple[int, str] | None = None
        for name, start, end in function_spans(path, text):
            if start <= line <= end and (best_span is None or start >= best_span[0]):
                best_span = (start, name)
        return best_span[1] if best_span else None
    return c_function_spans(text).get(line)


def c_function_spans(text: str) -> dict[int, str]:
    """Map line -> enclosing C/C++ function name, using brace depth; `extern "C" {` and
    `namespace x {` blocks are transparent (functions inside them still count as top level)."""
    lines = text.splitlines()
    owner: dict[int, str] = {}
    depth, base, current, pending = 0, 0, None, None
    for i, raw in enumerate(lines, start=1):
        code = re.sub(r"//.*$", "", raw)
        code = re.sub(r'"(?:\\.|[^"\\])*"', '""', code) if not re.match(r'^\s*extern\s+"C"', code) else code
        if depth == base and re.match(r'^\s*(?:extern\s+"C"|namespace\b[^;{]*)\s*\{\s*$', code):
            depth += 1
            base += 1
            continue
        if depth == base:
            m = _C_FUNC.match(code)
            if m and not code.rstrip().endswith(";"):
                pending = m.group("name")
        opens, closes = code.count("{"), code.count("}")
        if depth == base and opens and pending:
            current = pending
            pending = None
        if current:
            owner[i] = current
        depth += opens - closes
        if depth < base:
            base = max(depth, 0)
        if depth <= base:
            depth = max(depth, 0)
            if closes:
                current = None
            if code.strip().endswith(";"):
                pending = None
    return owner


def _is_test_path(rel: str) -> bool:
    parts = set(Path(rel).parts[:-1])
    name = Path(rel).name
    return bool(parts & TEST_PARTS) or name.startswith("test_") or name.endswith("_test.py")


# ------------------------------------------------------------------ fetch
def _download(url: str, sha256: str, cache: Path) -> bytes:
    cache.mkdir(parents=True, exist_ok=True)
    f = cache / url.rsplit("/", 1)[-1]
    if not f.exists():
        req = urllib.request.Request(url, headers={"User-Agent": "t3agent-bench"})
        with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 - pinned https URL, sha256 checked
            f.write_bytes(r.read())
    data = f.read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if got != sha256:
        raise RuntimeError(f"{url}: sha256 mismatch ({got})")
    return data


def _extract_tar(data: bytes, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        for m in tf.getmembers():
            parts = Path(m.name).parts
            if len(parts) < 2 or ".." in parts or m.issym() or m.islnk() or m.isdev():
                continue
            m.name = str(Path(*parts[1:]))
            tf.extract(m, dest, filter="data")


def _prune(root: Path, exclude_dirs: list[str]) -> None:
    for d in exclude_dirs or []:
        p = root / d
        if p.is_dir():
            shutil.rmtree(p)
    for p in list(root.rglob(".github")) + list(root.rglob(".gitmodules")):
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
        elif p.exists():
            p.unlink()


def tree_sha256(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(x for x in root.rglob("*") if x.is_file() and not x.is_symlink()):
        h.update(str(p.relative_to(root)).encode() + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def fetch_case(case: dict[str, Any], *, force: bool = False, log=print) -> dict[str, Any]:
    out = case_dir(case["id"])
    gt_file = out / "ground_truth.json"
    if gt_file.exists() and not force:
        return json.loads(gt_file.read_text(encoding="utf-8"))
    out.mkdir(parents=True, exist_ok=True)
    src = case["source"]
    vuln, fixed = out / "vuln", out / "fixed"
    hunks: list[dict[str, Any]] = []
    commits: dict[str, Any] = {}
    gt_paths = list(case.get("gt_paths") or [])

    if src["kind"] == "git":
        with tempfile.TemporaryDirectory(prefix="t3cve-") as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _git("init", "-q", cwd=repo)
            _git("remote", "add", "origin", src["url"], cwd=repo)
            _git("config", "core.sparseCheckout", "false", cwd=repo)
            cv = _fetch_commit(repo, src["vuln"])
            commits["vuln"] = cv
            cf = _fetch_commit(repo, src["fixed"]) if src.get("fixed") else None
            commits["fixed"] = cf
            log(f"  {case['id']}: vuln {cv[:12]}" + (f", fixed {cf[:12]}" if cf else ""))
            if cf and gt_paths:
                hunks = _diff_hunks_git(repo, cv, cf, gt_paths)
            _export(repo, cv, vuln, src.get("sparse"))
            if cf:
                _export(repo, cf, fixed, src.get("sparse"))
    elif src["kind"] == "multi":
        if vuln.exists():
            shutil.rmtree(vuln)
        vuln.mkdir(parents=True)
        for part in src["parts"]:
            with tempfile.TemporaryDirectory(prefix="t3cve-") as td:
                repo = Path(td) / "repo"
                repo.mkdir()
                _git("init", "-q", cwd=repo)
                _git("remote", "add", "origin", part["url"], cwd=repo)
                c = _fetch_commit(repo, part["vuln"])
                commits[part["dir"]] = c
                log(f"  {case['id']}: {part['dir']} {c[:12]}")
                _export(repo, c, vuln / part["dir"], part.get("sparse"))
    elif src["kind"] == "tarball":
        cache = get_settings().root / "workspace" / "bench" / "cache" / case["id"].lower()
        _extract_tar(_download(src["url_vuln"], src["sha256_vuln"], cache), vuln)
        commits["vuln"] = src["sha256_vuln"]
        if src.get("url_fixed"):
            _extract_tar(_download(src["url_fixed"], src["sha256_fixed"], cache), fixed)
            commits["fixed"] = src["sha256_fixed"]
            if gt_paths:
                hunks = _diff_hunks_files(vuln, fixed, gt_paths)
        log(f"  {case['id']}: tarballs verified")
    else:
        raise ValueError(f"{case['id']}: unknown source kind {src['kind']}")

    for root in (vuln, fixed):
        if root.exists():
            _prune(root, case.get("exclude_dirs") or [])

    hunks = [h for h in hunks if not _is_test_path(h["file"])] + [dict(g, kind="curated") for g in case.get("gt") or []]
    for h in hunks:
        if not h.get("function"):
            fn = None
            for ln in range(h["start"], h["end"] + 1):
                fn = enclosing_function(vuln / h["file"], ln)
                if fn:
                    break
            h["function"] = fn
    gt = {
        "case": case["id"], "cve": case["cve"], "title": case["title"], "tier": case["tier"], "split": case["split"],
        "bug_class": case["bug_class"], "family": case.get("family"), "cwe_accept": family(case), "primary": case.get("primary"),
        "hunks": hunks, "commits": commits, "has_fixed": fixed.exists(), "poc": case.get("poc", "none"),
        "sha256": {"vuln": tree_sha256(vuln), **({"fixed": tree_sha256(fixed)} if fixed.exists() else {})},
    }
    gt_file.write_text(json.dumps(gt, indent=2), encoding="utf-8")
    return gt


def load_gt(case_id: str) -> dict[str, Any]:
    return json.loads((case_dir(case_id) / "ground_truth.json").read_text(encoding="utf-8"))
