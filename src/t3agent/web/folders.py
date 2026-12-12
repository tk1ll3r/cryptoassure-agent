"""Persistent sidebar folder organization and pinned workspaces for CryptoAssure Studio.

Stored inside `<evidence_dir>/_studio_folders.json` so test fixtures isolating `evidence_dir`
never pollute the repository workspace. Deleting a custom folder only removes the grouping;
target profiles and run records remain untouched.
"""
from __future__ import annotations

import json
import re
import secrets
from pathlib import Path
from typing import Any

from t3agent.core.config import get_settings
from t3agent.core.util import now_iso


def state_path() -> Path:
    return get_settings().evidence_dir / "_studio_folders.json"


def load_state() -> dict[str, Any]:
    p = state_path()
    if not p.exists():
        return {"folders": [], "pinned": []}
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {"folders": [], "pinned": []}
        folders = [f for f in (raw.get("folders") or []) if isinstance(f, dict) and f.get("id") and f.get("name")]
        pinned = [str(x) for x in (raw.get("pinned") or []) if str(x).strip()]
        return {"folders": folders, "pinned": list(dict.fromkeys(pinned))}
    except (OSError, json.JSONDecodeError):
        return {"folders": [], "pinned": []}


def save_state(state: dict[str, Any]) -> None:
    p = state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(p)


def _slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    return (s[:28] or "folder") + "-" + secrets.token_hex(2)


def create_folder(name: str, *, targets: list[str] | None = None) -> dict[str, Any]:
    clean = " ".join(str(name or "").split()).strip()
    if not clean:
        raise ValueError("folder name is required")
    st = load_state()
    folder = {
        "id": _slug(clean),
        "name": clean[:64],
        "targets": list(dict.fromkeys(str(t).strip() for t in (targets or []) if str(t).strip())),
        "created_at": now_iso(),
    }
    st["folders"].append(folder)
    save_state(st)
    return folder


def rename_folder(folder_id: str, name: str) -> dict[str, Any]:
    clean = " ".join(str(name or "").split()).strip()
    if not clean:
        raise ValueError("folder name is required")
    st = load_state()
    for f in st["folders"]:
        if f["id"] == folder_id:
            f["name"] = clean[:64]
            save_state(st)
            return f
    raise KeyError(f"unknown folder '{folder_id}'")


def delete_folder(folder_id: str) -> dict[str, Any]:
    st = load_state()
    before = len(st["folders"])
    st["folders"] = [f for f in st["folders"] if f["id"] != folder_id]
    if len(st["folders"]) == before:
        raise KeyError(f"unknown folder '{folder_id}'")
    save_state(st)
    return {"removed": folder_id}


def assign_target(target_id: str, folder_id: str | None) -> dict[str, Any]:
    tid = str(target_id or "").strip()
    if not tid:
        raise ValueError("target_id is required")
    st = load_state()
    found_target_folder = None
    for f in st["folders"]:
        f["targets"] = [t for t in (f.get("targets") or []) if t != tid]
        if folder_id and f["id"] == folder_id:
            f["targets"].append(tid)
            found_target_folder = f["id"]
    if folder_id and found_target_folder is None:
        raise KeyError(f"unknown folder '{folder_id}'")
    save_state(st)
    return {"target_id": tid, "folder_id": found_target_folder}


def toggle_pin(target_id: str) -> dict[str, Any]:
    tid = str(target_id or "").strip()
    if not tid:
        raise ValueError("target_id is required")
    st = load_state()
    pinned = list(st["pinned"])
    if tid in pinned:
        pinned = [x for x in pinned if x != tid]
        is_pinned = False
    else:
        pinned.insert(0, tid)
        is_pinned = True
    st["pinned"] = pinned
    save_state(st)
    return {"target_id": tid, "pinned": is_pinned}
