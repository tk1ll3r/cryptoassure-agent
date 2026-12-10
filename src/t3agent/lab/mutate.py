"""Build flawed CryptoVault variants by applying mutations (M01..M13) to a copy of the secure build.

Each build gets a ground_truth.json (mutation -> CWE, file, line, expected detectors) and a
target.yaml profile, so the same scanners/tests run against secure, flawed and single-mutant builds.
"""
from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from t3agent.core.config import Settings, get_settings
from t3agent.core.util import now_iso, sha256_file, write_json

DEFAULT_FLAWED = ["M01", "M03", "M04", "M06", "M07", "M08", "M09", "M10", "M11", "M13"]
FLAWED_NAME = "cryptovault-flawed"


@dataclass
class Edit:
    path: str
    find: str
    replace: str


@dataclass
class Mutation:
    id: str
    label: str
    title: str
    track: str
    cwe: str | None
    cwe_accept: list[str]
    severity: str
    files: list[Edit]
    expected: dict[str, Any]
    remediation: str | None = None
    group: str | None = None
    run: dict[str, Any] = field(default_factory=dict)
    notes: str = ""

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "title": self.title,
            "track": self.track,
            "cwe": self.cwe,
            "cwe_accept": self.cwe_accept,
            "severity": self.severity,
            "expected": self.expected,
            "remediation": self.remediation,
            "group": self.group,
            "notes": self.notes,
        }


def mutations_dir(settings: Settings | None = None) -> Path:
    return (settings or get_settings()).root / "lab" / "mutations"


def secure_src(settings: Settings | None = None) -> Path:
    return (settings or get_settings()).root / "lab" / "cryptovault" / "secure"


def load_mutations(settings: Settings | None = None) -> dict[str, Mutation]:
    out: dict[str, Mutation] = {}
    for f in sorted(mutations_dir(settings).glob("M*.yaml")):
        d = yaml.safe_load(f.read_text(encoding="utf-8"))
        d["files"] = [Edit(**e) for e in d.get("files", [])]
        d["run"] = d.get("run") or {}
        out[d["id"]] = Mutation(**d)
    return out


def load_controls(settings: Settings | None = None) -> list[dict[str, Any]]:
    f = mutations_dir(settings) / "controls.yaml"
    return (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("controls", []) if f.exists() else []


def resolve_set(spec: str | list[str] | None, muts: dict[str, Mutation]) -> list[str]:
    if spec is None or spec in ("default", "all", ""):
        ids = list(DEFAULT_FLAWED)
    elif isinstance(spec, str):
        ids = [x.strip().upper() for x in spec.split(",") if x.strip()]
    else:
        ids = [x.upper() for x in spec]
    unknown = [i for i in ids if i not in muts]
    if unknown:
        raise ValueError(f"unknown mutations: {unknown} (known: {sorted(muts)})")
    groups: dict[str, list[str]] = {}
    for i in ids:
        g = muts[i].group
        if g:
            groups.setdefault(g, []).append(i)
    clash = {g: v for g, v in groups.items() if len(v) > 1}
    if clash:
        raise ValueError(f"mutually exclusive mutations in the same build: {clash}")
    return sorted(dict.fromkeys(ids))


def _line_of(text: str, snippet: str) -> int | None:
    first = next((ln for ln in snippet.splitlines() if ln.strip()), None)
    if first is None:
        return None
    for i, ln in enumerate(text.splitlines(), 1):
        if ln.rstrip() == first.rstrip():
            return i
    return None


def _apply(dst: Path, ids: list[str], muts: dict[str, Mutation]) -> list[dict[str, Any]]:
    records = []
    for mid in ids:
        m = muts[mid]
        locs = []
        for e in m.files:
            p = dst / e.path
            text = p.read_text(encoding="utf-8")
            n = text.count(e.find)
            if n != 1:
                raise RuntimeError(f"{mid}: expected exactly one match in {e.path}, found {n}")
            p.write_text(text.replace(e.find, e.replace), encoding="utf-8")
            locs.append({"file": e.path, "replace": e.replace})
        records.append({"mutation": m, "locs": locs})
    # resolve final line numbers once every mutation is applied
    out = []
    for r in records:
        m: Mutation = r["mutation"]
        locations = []
        for loc in r["locs"]:
            text = (dst / loc["file"]).read_text(encoding="utf-8")
            locations.append({"file": loc["file"], "line": _line_of(text, loc["replace"])})
        out.append({**m.public(), "locations": locations})
    return out


def _controls_present(dst: Path, settings: Settings) -> list[dict[str, Any]]:
    out = []
    for c in load_controls(settings):
        p = dst / c["file"]
        if not p.exists():
            continue
        text = p.read_text(encoding="utf-8")
        if c["pattern"] in text:
            line = next((i for i, ln in enumerate(text.splitlines(), 1) if c["pattern"] in ln), None)
            out.append({**c, "line": line})
    return out


def _profile_for_build(name: str, dst: Path, ids: list[str], muts: dict[str, Mutation], settings: Settings) -> dict[str, Any]:
    base = yaml.safe_load((settings.targets_dir / "cryptovault-secure.yaml").read_text(encoding="utf-8"))
    is_flawed = name == FLAWED_NAME
    port = settings.port("cryptovault_flawed" if is_flawed else "cryptovault_variant")
    svc = "cv-flawed" if is_flawed else f"variant:{name}"
    rel = dst.relative_to(settings.root)
    base.update(
        id=name,
        name=f"CryptoVault ({'flawed build' if is_flawed else 'single-mutant ' + ','.join(ids)})",
        description=f"Lab build with mutations {','.join(ids)} (ground truth in {rel}/ground_truth.json)",
        tags=["lab", "cryptovault", "python", "flawed"],
        ground_truth=str(rel / "ground_truth.json"),
    )
    base["source"]["paths"] = [str(rel)]
    base["sbom"] = [{"type": "requirements", "path": str(rel / "requirements.txt")}]
    service = base["service"]
    service["base_url"] = f"http://{settings.lab.host}:{port}"
    service["lifecycle"] = {"managed": f"lab:{svc}"}
    logname = "cv-flawed" if is_flawed else "cv-variant"
    service["log_files"] = [f"{settings.paths.lab_runtime}/logs/{logname}.app.log"]
    if is_flawed and service.get("tls"):
        service["tls"] = {**service["tls"], "port": settings.port("tls_weak")}
    return base


def build(name: str, ids: list[str], settings: Settings | None = None) -> Path:
    settings = settings or get_settings()
    muts = load_mutations(settings)
    ids = resolve_set(ids, muts)
    build_root = settings.lab_build
    dst = build_root / name
    # only ever delete inside our own generated build directory
    if dst.exists():
        if build_root.resolve() not in dst.resolve().parents:
            raise RuntimeError(f"refusing to delete {dst}")
        shutil.rmtree(dst)
    shutil.copytree(secure_src(settings), dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    applied = _apply(dst, ids, muts)
    workers = max([int(muts[i].run.get("workers", 1)) for i in ids] + [1])
    gt = {
        "build": name,
        "created_at": now_iso(),
        "mutations": applied,
        "controls_present": _controls_present(dst, settings),
        "run": {"workers": workers},
        "secure_source": {str(p.relative_to(secure_src(settings))): sha256_file(p) for p in sorted(secure_src(settings).rglob("*")) if p.is_file() and "__pycache__" not in p.parts},
    }
    write_json(dst / "ground_truth.json", gt)
    prof = _profile_for_build(name, dst, ids, muts, settings)
    (dst / "target.yaml").write_text(yaml.safe_dump(prof, sort_keys=False, width=200), encoding="utf-8")
    return dst


def build_flawed(spec: str | None = None, settings: Settings | None = None) -> Path:
    settings = settings or get_settings()
    return build(FLAWED_NAME, resolve_set(spec, load_mutations(settings)), settings)


def build_variant(mid: str, settings: Settings | None = None) -> Path:
    mid = mid.upper()
    return build(f"cv-{mid}", [mid], settings)


def read_ground_truth(path: Path) -> dict[str, Any]:
    import json

    return json.loads(Path(path).read_text(encoding="utf-8"))
