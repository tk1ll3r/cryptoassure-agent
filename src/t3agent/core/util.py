"""Small shared helpers: canonical JSON, hashing, ids, time."""
from __future__ import annotations

import base64
import dataclasses
import datetime as _dt
import enum
import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any


def utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def now_iso() -> str:
    return utcnow().isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _default(o: Any) -> Any:
    # pydantic v2 models
    if hasattr(o, "model_dump"):
        return o.model_dump(mode="json")
    if dataclasses.is_dataclass(o) and not isinstance(o, type):
        return dataclasses.asdict(o)
    if isinstance(o, (bytes, bytearray, memoryview)):
        return {"$bytes_b64": base64.b64encode(bytes(o)).decode()}
    if isinstance(o, (_dt.datetime, _dt.date)):
        return o.isoformat()
    if isinstance(o, Path):
        return str(o)
    if isinstance(o, (set, frozenset)):
        return sorted(o, key=lambda x: json.dumps(x, sort_keys=True, default=str))
    if isinstance(o, enum.Enum):
        return o.value
    try:  # numpy scalars / arrays without importing numpy
        if hasattr(o, "tolist"):
            return o.tolist()
        if hasattr(o, "item"):
            return o.item()
    except Exception:  # pragma: no cover
        pass
    return str(o)


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding used for hashing evidence (sorted keys, no spaces)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_default).encode("utf-8")


def to_jsonable(obj: Any) -> Any:
    return json.loads(canonical_json(obj))


def pretty_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False, default=_default)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk: int = 1 << 16) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def new_run_id() -> str:
    return "R" + utcnow().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)


def short_hash(data: bytes | str, n: int = 12) -> str:
    if isinstance(data, str):
        data = data.encode()
    return sha256_hex(data)[:n]


def env_flag(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(pretty_json(obj) + "\n", encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def iter_jsonl(path: Path):
    import gzip

    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


def write_jsonl(path: Path, rows, compress: bool | None = None) -> int:
    import gzip

    path.parent.mkdir(parents=True, exist_ok=True)
    if compress is None:
        compress = str(path).endswith(".gz")
    opener = gzip.open if compress else open
    n = 0
    with opener(path, "wt", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False, separators=(",", ":"), default=_default) + "\n")
            n += 1
    return n
