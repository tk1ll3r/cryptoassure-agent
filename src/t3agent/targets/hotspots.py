"""Rank the functions of a source tree by how much cryptographic logic they contain.

Large repositories cannot be read end to end inside an agent's budget. This index points the agent at
the functions where key, nonce, signature, token, AEAD, KDF and randomness handling actually happens,
so it can check the relevant invariants there first. Patterns are generic (API and vocabulary of each
primitive), not tied to any particular library or vulnerability.
"""
from __future__ import annotations

import ast
import re
from collections import Counter
from pathlib import Path
from typing import Any

CATEGORIES: dict[str, list[str]] = {
    "signature": [r"\bverify\w*\b", r"\bsign\w*\b", r"\becdsa\b", r"\beddsa\b", r"\bed25519\b", r"\bsignature\b", r"\bsecp\d+\w*", r"\bcurve\b",
                  r"\bpoint\w*\b", r"\binfinity\b", r"\b(?:r|s)\s*(?:==|<=|>=|<|>)\s*0\b", r"\bder\b", r"\bdecode_?(?:der|sig)\w*", r"\bASN1\b", r"\bPKCS\w*"],
    "token": [r"\bjw[sted]\b", r"\bjwk\b", r"\bjku\b", r"\balg(?:orithm)?s?\b", r"\bhs256\b|\brs256\b|\bes256\b", r"\bhmac\b", r"\bprepare_key\b",
              r"\bpublic_?key\b", r"-----BEGIN", r"\bssh-(?:rsa|ed25519)\b", r"ecdsa-sha2", r"\bclaims?\b", r"\bheader\b", r"\bserializ\w*", r"\bVerifyAudience\b"],
    "randomness": [r"\brandom\w*\b", r"\brand\s*\(", r"\bsrand\w*\b", r"\bmt19937\w*\b", r"\brandom_device\b", r"\burandom\b", r"\bgetrandom\b",
                   r"\bseed\w*\b", r"\bentropy\b", r"\bSystemRandom\b", r"\bsecrets\.\w+", r"\bRAND_bytes\b", r"\bgetRandomValues\b", r"\btime\s*\("],
    "nonce": [r"\bnonce\w*\b", r"\biv\b", r"\bk\s*=", r"\bgen_?k\b", r"\bcounter\b", r"\brfc\s*6979\b", r"\bdeterministic\b", r"\bseq(?:uence)?_?num\w*\b"],
    "aead": [r"\bgcm\b", r"\bccm\b", r"\bpoly1305\b", r"\bchacha20\b", r"\baead\b", r"\btag\w*\b", r"\bfinalize\w*\b", r"\bmac\b"],
    "kdf": [r"\bhkdf\b", r"\bpbkdf2?\b", r"\bkdf\b", r"\bderive\w*\b", r"\biterations?\b", r"\bsalt\b", r"\bscrypt\b", r"\bargon2\w*\b", r"\blength\b"],
    "padding": [r"\bpkcs1\w*\b", r"\bpadding\b", r"\boaep\b", r"\bunpad\w*\b", r"\bpss\b", r"\bdigestInfo\b", r"\bASN\.?1\b"],
    "transport": [r"\bkex\w*\b", r"\bstrict[_-]?kex\b", r"\bhandshake\b", r"\bnewkeys\b", r"\bpublicKeyCallback\b", r"\bauthMethod\b", r"\bpacket\w*\b"],
    "tls": [r"verify\s*=\s*False", r"\bCERT_NONE\b", r"\bcheck_hostname\b", r"\bssl\w*\b", r"\bSSL_VERIFY_NONE\b", r"\bInsecureSkipVerify\b"],
    "keystore": [r"\bchmod\b", r"\bos\.open\b", r"\b0o?6[04]{2}\b", r"\bprivate_?key\w*\b", r"\bwrite_private\w*\b", r"\bkeystore\b", r"\bmnemonic\b", r"\bwallet\b"],
}
_COMPILED = {c: [re.compile(p, re.I) for p in ps] for c, ps in CATEGORIES.items()}
SOURCE_EXT = {".py", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".go", ".js", ".ts", ".mjs", ".cjs", ".rs", ".java"}
LOW_PRIORITY = re.compile(r"(^|/)(tests?|testing|__tests__|spec|docs?|examples?|samples?|vendor|third[_-]?party|benchmarks?|fuzz\w*)(/|$)|(_test\.go|\.spec\.[jt]s|\.test\.[jt]s)$", re.I)

_GO_FUNC = re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(")
_JS_FUNC = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:"
    r"function\s+(?P<f1>[A-Za-z_$][\w$]*)\s*\(|"
    r"(?:const|let|var)\s+(?P<f2>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>)|"
    r"(?:[\w$.]+\.prototype\.|[\w$.]+\.)(?P<f3>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\b|"
    r"(?P<f5>[A-Za-z_$][\w$]*)\s*:\s*(?:async\s+)?function\b|"
    r"(?P<f4>[A-Za-z_$][\w$]*)\s*\([^;{}]*\)\s*\{)"
)
_JS_SKIP = {"if", "for", "while", "switch", "catch", "with", "return", "else", "try"}
_RS_FUNC = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(?P<name>[A-Za-z_]\w*)")
_HIGH_RISK_SMELLS = [
    re.compile(p, re.I)
    for p in (
        r"\bmt19937(?:_64)?\b|\bminstd_rand\b|\bdefault_random_engine\b",
        r"\bsrand\s*\(|\brand\s*\(|\brandom_device\b|\bMath\.random\b",
        r"-----BEGIN\s+(?:PUBLIC|PRIVATE|RSA|EC|OPENSSH)",
        r"\bprepare_key\b|\bimport_key\b|\bload_key\b",
        r"\bchmod\b|\bos\.open\b|\bwrite_private\w*\b",
        r"\bpkcs1\w*\b|\bdigestInfo\b|\bremove_integer\b|\bfrom_?der\b",
        r"\bfinalize_with_tag\b|\btag_len\w*\b|\bmin_tag_length\b",
        r"\bstrict[_-]?kex\b|\bkex_?init\b|\bseq(?:uence)?_?num\w*\b",
        r"\bverify(?:_?sig\w*|Audience|Certificate)?\b",
        r"\bpoint\w*(?:Add|Mul|Infinity)\b|\bgen_?k\b",
    )
]


def _brace_spans(text: str, matcher) -> list[tuple[str, int, int]]:
    lines = text.splitlines()
    out: list[tuple[str, int, int]] = []
    stack: list[tuple[str, int, int]] = []  # (name, start_line, start_depth)
    depth = 0
    pending: tuple[str, int] | None = None
    for i, raw in enumerate(lines, start=1):
        code = re.sub(r"//.*$", "", raw)
        code = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '""', code)
        name = matcher(code)
        if name and pending is None:
            pending = (name, i)
        opens, closes = code.count("{"), code.count("}")
        if opens and pending is not None:
            stack.append((pending[0], pending[1], depth))
            pending = None
        depth += opens - closes
        if depth < 0:
            depth = 0
        while stack and depth <= stack[-1][2]:
            fn_name, start_ln, _ = stack.pop()
            out.append((fn_name, start_ln, i))
        if pending is not None and (code.rstrip().endswith(";") or i - pending[1] > 4):
            pending = None
    for fn_name, start_ln, _ in stack:
        out.append((fn_name, start_ln, len(lines)))
    out.sort(key=lambda x: x[1])
    return out


def _functions_go(text: str) -> list[tuple[str, int, int]]:
    def _m(code: str) -> str | None:
        m = _GO_FUNC.match(code)
        return m.group("name") if m else None
    return _brace_spans(text, _m)


def _functions_js(text: str) -> list[tuple[str, int, int]]:
    def _m(code: str) -> str | None:
        m = _JS_FUNC.match(code)
        if not m:
            return None
        name = m.group("f1") or m.group("f2") or m.group("f3") or m.group("f5") or m.group("f4")
        if not name or name in _JS_SKIP:
            return None
        return name
    return _brace_spans(text, _m)


def _functions_rust(text: str) -> list[tuple[str, int, int]]:
    def _m(code: str) -> str | None:
        m = _RS_FUNC.match(code)
        return m.group("name") if m else None
    return _brace_spans(text, _m)


def _functions_python(text: str) -> list[tuple[str, int, int]]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    out: list[tuple[str, int, int]] = []

    def walk(node: ast.AST, cls_stack: list[str]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                walk(child, cls_stack + [child.name])
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qname = ".".join(cls_stack + [child.name]) if cls_stack else child.name
                out.append((qname, child.lineno, getattr(child, "end_lineno", child.lineno)))
                walk(child, cls_stack)
            else:
                walk(child, cls_stack)

    walk(tree, [])
    return out


def _functions_c(text: str) -> list[tuple[str, int, int]]:
    from t3agent.eval.cve.corpus import c_function_spans

    spans = c_function_spans(text)
    out: list[tuple[str, int, int]] = []
    for line in sorted(spans):
        name = spans[line]
        if out and out[-1][0] == name and out[-1][2] >= line - 1:
            out[-1] = (name, out[-1][1], line)
        else:
            out.append((name, line, line))
    return out


def function_spans(path: Path, text: str) -> list[tuple[str, int, int]]:
    suf = path.suffix.lower()
    if suf == ".py":
        return _functions_python(text)
    if suf == ".go":
        return _functions_go(text)
    if suf in {".js", ".ts", ".mjs", ".cjs"}:
        return _functions_js(text)
    if suf == ".rs":
        return _functions_rust(text)
    return _functions_c(text)


def read_symbol(files: list[Path], symbol: str, *, file_hint: str = "", root: Path | None = None, max_lines: int = 320) -> dict[str, Any]:
    """Return the exact numbered body of `symbol` (function/method name) in the target source tree."""
    want = symbol.strip().rstrip("()").split(".")[-1].split("::")[-1]
    hint = file_hint.strip().lstrip("./")
    matches: list[dict[str, Any]] = []
    for f in files:
        if f.suffix.lower() not in SOURCE_EXT:
            continue
        rel = str(f.relative_to(root)) if root and str(f).startswith(str(root)) else str(f)
        if hint and hint not in rel and not rel.endswith(hint):
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        for name, start, end in function_spans(f, text):
            short_name = name.split(".")[-1].split("::")[-1]
            if short_name == want or name == symbol:
                clipped_end = min(end, start + max_lines - 1)
                numbered = "\n".join(f"{i:5d}  {lines[i - 1]}" for i in range(start, clipped_end + 1))
                matches.append({
                    "file": rel,
                    "path": str(f),
                    "symbol": name,
                    "start_line": start,
                    "end_line": end,
                    "truncated": clipped_end < end,
                    "text": numbered,
                    "_prio": 0 if not LOW_PRIORITY.search(rel) else 1,
                })
    matches.sort(key=lambda m: (m["_prio"], m["file"], m["start_line"]))
    for m in matches:
        m.pop("_prio", None)
    return {"symbol": symbol, "n_matches": len(matches), "matches": matches[:10]}


def score_text(text: str) -> tuple[float, Counter]:
    cats: Counter = Counter()
    for cat, rxs in _COMPILED.items():
        n = sum(len(rx.findall(text)) for rx in rxs)
        if n:
            cats[cat] = n
    smell_hits = sum(1 for rx in _HIGH_RISK_SMELLS if rx.search(text))
    # breadth + high-risk cryptographic smells matter more than boilerplate repetition
    score = sum(min(n, 6) for n in cats.values()) + 2.0 * len(cats) + 4.5 * smell_hits
    return score, cats


def rank(files: list[Path], root: Path | None = None, top: int = 25, max_bytes: int = 600_000, max_per_file: int = 3) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for f in files:
        if f.suffix.lower() not in SOURCE_EXT:
            continue
        try:
            if f.stat().st_size > max_bytes:
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(f.relative_to(root)) if root and str(f).startswith(str(root)) else str(f)
        lines = text.splitlines()
        weight = 0.25 if LOW_PRIORITY.search(rel) else 1.0
        for name, start, end in function_spans(f, text):
            if end - start > 400:
                end = start + 400
            body = "\n".join(lines[start - 1:end])
            score, cats = score_text(body + " " + name)
            if score < 4.5:
                continue
            rows.append({"file": rel, "function": name, "start": start, "end": end, "score": round(score * weight, 1),
                         "categories": dict(cats.most_common())})
    rows.sort(key=lambda r: (-r["score"], r["file"], r["start"]))
    if max_per_file > 0:
        diverse: list[dict[str, Any]] = []
        overflow: list[dict[str, Any]] = []
        per_file: Counter = Counter()
        for r in rows:
            if per_file[r["file"]] < max_per_file:
                per_file[r["file"]] += 1
                diverse.append(r)
            else:
                overflow.append(r)
        return (diverse + overflow)[:top]
    return rows[:top]
