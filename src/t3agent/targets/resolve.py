"""Turn the targets a user writes in a prompt into target profiles.

A prompt can name what to audit directly instead of picking a fixed profile:

* ``https://staging.shop.example/api``      -> a web service (black-box)
* ``github.com/owner/repo@v1.2.0``           -> a git repository (source audit)
* ``https://gitlab.com/o/r.git``             -> a git repository
* ``/home/me/project`` or ``~/project``      -> a local folder (source audit)
* ``@productsim-flawed``                     -> an existing profile

``parse_target_refs`` only parses; ``materialize`` writes the profile. Repositories and web
services become ad-hoc profiles under ``workspace/targets/`` (gitignored); local folders reuse
the Studio folder-sync profiles (``configs/targets/local-*.yaml``). A web host that is not local
and not covered by an existing authorized profile needs an explicit scope acknowledgement from
the operator before live tools may touch it (the profile stays ``authorized: false`` until then).
"""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from t3agent.core.config import Settings, get_settings

REPO_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
_TRAIL = ".,;:!?)]}>'\"`"

_RE_REPO = re.compile(
    r"(?<![\w@/.-])(?:https?://)?(?:www\.)?(?P<host>" + "|".join(re.escape(h) for h in REPO_HOSTS) + r")/"
    r"(?P<owner>[A-Za-z0-9][\w.-]*)/(?P<repo>[A-Za-z0-9][\w.-]*?)(?:\.git)?"
    r"(?:/(?:tree|commit|releases/tag)/(?P<tree>[\w./-]+)|@(?P<at>[\w./-]+))?(?=$|[\s,;)\]>'\"`])"
)
_RE_GITURL = re.compile(r"(?<![\w/])(?P<url>https?://[^\s<>\"'`]+?\.git)(?:@(?P<at>[\w./-]+))?(?=$|[\s,;)\]>'\"`])")
_RE_URL = re.compile(r"(?<![\w/])(?P<url>https?://[^\s<>\"'`]+)")
_RE_BAD_SCHEME = re.compile(r"(?<![\w])(?P<url>(?:file|javascript|data|vbscript):[^\s]+)", re.I)
_RE_PATH = re.compile(r"(?:(?<=\s)|^|(?<=[(\[\"'`]))(?P<path>~(?:/[^\s\"'`<>|;]*)?|/(?:[\w.@+-]+/?)+)")
_RE_MENTION = re.compile(r"(?<![\w@./-])@(?P<id>[A-Za-z0-9][\w.-]*[\w])")


@dataclass
class TargetRef:
    kind: str  # web | repo | path | known | invalid
    spec: str  # normalized spec (URL, url@ref, absolute path, or profile id)
    label: str  # short label for a chip
    raw: str = ""  # text as written in the prompt
    start: int = 0
    end: int = 0
    known_id: str | None = None
    needs_scope_ack: bool = False
    url: str | None = None
    ref: str | None = None
    error: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _strip_trailing(s: str) -> str:
    while s and s[-1] in _TRAIL:
        s = s[:-1]
    return s


def _overlaps(spans: list[tuple[int, int]], a: int, b: int) -> bool:
    return any(a < e and s < b for s, e in spans)


def _known_profiles(settings: Settings) -> list[Any]:
    from t3agent.targets.profile import list_targets

    try:
        return list_targets(settings)
    except Exception:
        return []


def _host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def _allow_hosts(settings: Settings) -> set[str]:
    """Hosts the operator pre-authorized in configs/policy.yaml (allowlists.hosts)."""
    import yaml

    p = settings.root / "configs" / "policy.yaml"
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception:
        return set()
    hosts = ((raw.get("allowlists") or {}).get("hosts")) or []
    return {str(h).lower() for h in hosts}


def parse_target_refs(text: str, settings: Settings | None = None) -> list[TargetRef]:
    """Find every target reference in free text, in order of appearance, without side effects."""
    settings = settings or get_settings()
    text = text or ""
    refs: list[TargetRef] = []
    spans: list[tuple[int, int]] = []
    profiles = _known_profiles(settings)
    by_id = {p.id: p for p in profiles}

    def add(ref: TargetRef) -> None:
        refs.append(ref)
        spans.append((ref.start, ref.end))

    for m in _RE_BAD_SCHEME.finditer(text):
        raw = _strip_trailing(m.group("url"))
        add(TargetRef("invalid", raw, raw[:40], raw=raw, start=m.start(), end=m.start() + len(raw), error="unsupported URL scheme"))

    for m in _RE_REPO.finditer(text):
        if _overlaps(spans, m.start(), m.end()):
            continue
        host, owner, repo = m.group("host").lower(), m.group("owner"), _strip_trailing(m.group("repo"))
        ref = _strip_trailing(m.group("tree") or m.group("at") or "") or None
        url = f"https://{host}/{owner}/{repo}.git"
        label = f"{owner}/{repo}" + (f"@{ref}" if ref else "")
        add(TargetRef("repo", url + (f"@{ref}" if ref else ""), label, raw=m.group(0), start=m.start(), end=m.end(), url=url, ref=ref))

    for m in _RE_GITURL.finditer(text):
        if _overlaps(spans, m.start(), m.end()):
            continue
        url = m.group("url")
        ref = _strip_trailing(m.group("at") or "") or None
        name = url.rstrip("/").rsplit("/", 1)[-1][:-4]
        add(TargetRef("repo", url + (f"@{ref}" if ref else ""), name + (f"@{ref}" if ref else ""), raw=m.group(0), start=m.start(), end=m.end(), url=url, ref=ref))

    allow = _allow_hosts(settings)
    for m in _RE_URL.finditer(text):
        if _overlaps(spans, m.start(), m.end()):
            continue
        url = _strip_trailing(m.group("url"))
        u = urlparse(url)
        if not u.hostname:
            continue
        end = m.start() + len(url)
        host = u.hostname.lower()
        known = next((p for p in profiles if p.service and _host_of(p.service.base_url or "") == host
                      and (urlparse(p.service.base_url).port or None) == (u.port or None)), None)
        if known is not None:
            add(TargetRef("known", known.id, known.id, raw=url, start=m.start(), end=end, known_id=known.id, url=url))
            continue
        base = f"{u.scheme}://{u.netloc}"
        local = host in LOCAL_HOSTS or host.endswith(".localhost") or host == settings.lab.host
        add(TargetRef("web", base, u.netloc, raw=url, start=m.start(), end=end, url=url, needs_scope_ack=not (local or host in allow),
                      extra={"path": u.path or "/"}))

    for m in _RE_MENTION.finditer(text):
        if _overlaps(spans, m.start(), m.end()):
            continue
        tid = m.group("id")
        if tid in by_id:
            add(TargetRef("known", tid, tid, raw=m.group(0), start=m.start(), end=m.end(), known_id=tid))
        else:
            add(TargetRef("invalid", tid, f"@{tid}", raw=m.group(0), start=m.start(), end=m.end(), error="unknown target"))

    for m in _RE_PATH.finditer(text):
        raw = _strip_trailing(m.group("path"))
        if not raw or raw in ("/", "~") or _overlaps(spans, m.start("path"), m.start("path") + len(raw)):
            continue
        if raw.count("/") < 2 and not raw.startswith("~"):
            continue  # "/compact", "/full-audit": slash commands, not paths
        p = Path(os.path.expanduser(raw)).resolve()
        start = m.start("path")
        if not p.exists() or not p.is_dir():
            add(TargetRef("invalid", str(p), raw, raw=raw, start=start, end=start + len(raw), error="folder not found"))
            continue
        known = next((t for t in profiles if t.source and any(_same_dir(d, p) for d in t.source_dirs(settings))), None)
        if known is not None:
            add(TargetRef("known", known.id, known.id, raw=raw, start=start, end=start + len(raw), known_id=known.id))
        else:
            add(TargetRef("path", str(p), p.name or str(p), raw=raw, start=start, end=start + len(raw)))

    refs.sort(key=lambda r: r.start)
    return refs


def _same_dir(a: Path, b: Path) -> bool:
    try:
        return a.resolve() == b.resolve()
    except OSError:
        return False


def _slug(s: str, n: int = 40) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:n].strip("-") or "target"


def adhoc_dir(settings: Settings | None = None) -> Path:
    settings = settings or get_settings()
    return settings.root / "workspace" / "targets"


def adhoc_id(ref: TargetRef) -> str:
    if ref.kind == "repo":
        base = ref.url.rstrip("/").removesuffix(".git").split("://", 1)[-1].split("/", 1)[-1]
        tail = f"-{_slug(ref.ref, 16)}" if ref.ref else ""
        return f"repo-{_slug(base, 40)}{tail}"
    if ref.kind == "web":
        return f"web-{_slug(urlparse(ref.spec).netloc, 48)}"
    if ref.kind == "path":
        return f"local-{_slug(Path(ref.spec).name or 'folder')}"
    return ref.spec


def materialize(ref: TargetRef, *, scope_ack: bool = False, fetch: bool = True, settings: Settings | None = None,
                environment: str = "staging") -> str:
    """Create (or reuse) the profile for a reference and return its target id."""
    from t3agent.targets.onboard import draft_profile, scan_source, to_yaml
    from t3agent.targets.profile import TargetProfile, get_target

    settings = settings or get_settings()
    if ref.kind == "invalid":
        raise ValueError(f"{ref.raw or ref.spec}: {ref.error}")
    if ref.kind == "known":
        return ref.known_id or ref.spec
    tid = adhoc_id(ref)
    if ref.kind == "path":
        dest = settings.targets_dir / f"{tid}.yaml"
        if dest.exists():
            return tid
        prof, notes = draft_profile(tid, source=[ref.spec], environment=environment)
        prof["name"] = Path(ref.spec).name or tid
        prof["description"] = f"Local folder named in a prompt: {ref.spec}"
        TargetProfile(**prof)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(to_yaml(prof, notes), encoding="utf-8")
        return tid

    dest = adhoc_dir(settings) / f"{tid}.yaml"
    dest.parent.mkdir(parents=True, exist_ok=True)
    if ref.kind == "repo":
        git = ref.url + (f"@{ref.ref}" if ref.ref else "")
        prof, notes = draft_profile(tid, git=git, environment=environment)
        prof["name"] = ref.label
        prof["description"] = f"Repository named in a prompt: {ref.label}"
        prof.pop("engagement", None)
        prof.setdefault("tags", []).append("adhoc")
        TargetProfile(**prof)
        if fetch:
            from t3agent.targets.workspace import ensure_git

            info = ensure_git(TargetProfile(**prof, profile_path=str(dest)))
            sc = scan_source([Path(info["path"])])
            langs = list(sc["languages"]) or ["python"]
            prof["source"]["languages"] = langs
            if sc["sbom"]:
                prof["sbom"] = sc["sbom"]
        dest.write_text(to_yaml(prof, notes), encoding="utf-8")
        return tid

    # web
    host = urlparse(ref.spec).hostname or ""
    prof, notes = draft_profile(tid, base_url=ref.spec, environment=environment)
    prof["name"] = urlparse(ref.spec).netloc
    prof["description"] = f"Web service named in a prompt: {ref.spec}"
    authorized = scope_ack or not ref.needs_scope_ack
    prof["authorized"] = bool(authorized)
    eng = prof.setdefault("engagement", {})
    eng["scope_hosts"] = [host]
    eng["authorization_ref"] = "operator acknowledged scope in Studio" if scope_ack else ("local host" if not ref.needs_scope_ack else "NOT ACKNOWLEDGED")
    eng.pop("window", None)
    eng.pop("owner_contact", None)
    eng.pop("test_accounts", None)
    prof.setdefault("tags", []).append("adhoc")
    if dest.exists():
        # keep an earlier acknowledgement
        try:
            old = get_target(tid, settings)
            if old.authorized:
                prof["authorized"] = True
                eng["authorization_ref"] = (old.engagement.authorization_ref if old.engagement else None) or eng["authorization_ref"]
        except Exception:
            pass
    TargetProfile(**prof)
    dest.write_text(to_yaml(prof, notes), encoding="utf-8")
    return tid


def resolve_prompt(text: str, *, explicit: list[str] | None = None, scope_ack: list[str] | None = None, fetch: bool = True,
                   settings: Settings | None = None) -> dict[str, Any]:
    """Resolve the targets of a run: explicit specs first, otherwise the references in the prompt.

    Returns ``{"targets": [ids], "refs": [...], "errors": [...], "needs_ack": [...]}``.
    """
    settings = settings or get_settings()
    acks = {a.lower() for a in (scope_ack or [])}
    refs: list[TargetRef] = []
    for spec in explicit or []:
        spec = str(spec).strip()
        if not spec:
            continue
        found = parse_target_refs(spec if not re.fullmatch(r"[A-Za-z0-9][\w.-]*", spec) else f"@{spec}", settings)
        refs.extend(found or [TargetRef("invalid", spec, spec, raw=spec, error="not a target reference")])
    if not refs:
        refs = parse_target_refs(text, settings)
    out: dict[str, Any] = {"targets": [], "refs": [r.to_dict() for r in refs], "errors": [], "needs_ack": []}
    for r in refs:
        if r.kind == "invalid":
            out["errors"].append(f"{r.raw or r.spec}: {r.error}")
            continue
        if r.kind == "web" and r.needs_scope_ack and _host_of(r.spec) not in acks:
            out["needs_ack"].append(r.to_dict())
            continue
        try:
            tid = materialize(r, scope_ack=r.kind == "web" and _host_of(r.spec) in acks, fetch=fetch, settings=settings)
        except Exception as e:
            out["errors"].append(f"{r.label}: {type(e).__name__}: {e}")
            continue
        if tid not in out["targets"]:
            out["targets"].append(tid)
    return out


def stable_token(*parts: str, n: int = 6) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:n]
