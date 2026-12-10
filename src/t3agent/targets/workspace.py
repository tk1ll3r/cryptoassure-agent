"""Fetch a target's source from git into workspace/<target>/src (shallow, read-only use) and
record the exact commit, so a report always says which code was tested."""
from __future__ import annotations

import subprocess
from typing import Any

from t3agent.targets.profile import TargetProfile


def _git(*args: str, cwd=None, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=timeout)


def ensure_git(profile: TargetProfile) -> dict[str, Any]:
    g = profile.source.git
    dest = profile.workspace_dir() / "src"
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not (dest / ".git").exists():
        args = ["clone", "--depth", "1"] + (["--branch", g.ref] if g.ref and not _looks_like_sha(g.ref) else []) + [g.url, str(dest)]
        p = _git(*args)
        if p.returncode != 0:
            raise RuntimeError(f"git clone failed: {p.stderr[-400:]}")
        if g.ref and _looks_like_sha(g.ref):
            _checkout(dest, g.ref)
    elif g.ref:
        _checkout(dest, g.ref)
    else:
        p = _git("pull", "--ff-only", cwd=dest)
        if p.returncode != 0:
            raise RuntimeError(f"git pull failed: {p.stderr[-400:]}")
    commit = _git("rev-parse", "HEAD", cwd=dest).stdout.strip()
    return {"url": g.url, "ref": g.ref, "commit": commit, "path": str(dest)}


def _looks_like_sha(ref: str) -> bool:
    return len(ref) >= 7 and all(c in "0123456789abcdef" for c in ref.lower())


def _checkout(dest, ref: str) -> None:
    p = _git("fetch", "--depth", "1", "origin", ref, cwd=dest)
    if p.returncode != 0:
        raise RuntimeError(f"git fetch {ref} failed: {p.stderr[-400:]}")
    p = _git("checkout", "--detach", "FETCH_HEAD", cwd=dest)
    if p.returncode != 0:
        raise RuntimeError(f"git checkout failed: {p.stderr[-400:]}")
