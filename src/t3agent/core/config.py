"""Project settings loaded from configs/agent.yaml (with sane defaults)."""
from __future__ import annotations

import functools
import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


def project_root() -> Path:
    env = os.environ.get("T3_ROOT")
    if env:
        return Path(env).resolve()
    # src/t3agent/core/config.py -> project root is 3 levels above "src"
    return Path(__file__).resolve().parents[3]


class LLMSettings(BaseModel):
    model: str = "claude-opus-5-5"
    effort: str = "high"
    max_tokens: int = 64000
    fallbacks: str | None = "default"
    max_turns: int = 80
    report_language: str = "vi"
    parallel_tools: bool = True


class PathSettings(BaseModel):
    evidence: str = "evidence"
    reports: str = "reports"
    data: str = "data"
    lab_runtime: str = "lab/runtime"
    lab_build: str = "lab/build"
    targets: str = "configs/targets"


class LabSettings(BaseModel):
    host: str = "127.0.0.1"
    ports: dict[str, int] = Field(
        default_factory=lambda: {
            "cryptovault_secure": 8081,
            "cryptovault_flawed": 8082,
            "cryptovault_variant": 8083,
            "kms": 8090,
            "tls": 8443,
            "tls_weak": 8444,
            "canary": 8099,
            "web": 8000,
        }
    )


class Settings(BaseModel):
    root: Path
    llm: LLMSettings = Field(default_factory=LLMSettings)
    paths: PathSettings = Field(default_factory=PathSettings)
    lab: LabSettings = Field(default_factory=LabSettings)
    raw: dict[str, Any] = Field(default_factory=dict)

    def p(self, rel: str | Path) -> Path:
        """Resolve a path relative to the project root (absolute paths are kept)."""
        rel = Path(os.path.expanduser(str(rel)))
        return rel if rel.is_absolute() else (self.root / rel).resolve()

    @property
    def evidence_dir(self) -> Path:
        return self.p(os.environ.get("T3_EVIDENCE_DIR") or self.paths.evidence)

    @property
    def reports_dir(self) -> Path:
        return self.p(self.paths.reports)

    @property
    def data_dir(self) -> Path:
        return self.p(self.paths.data)

    @property
    def lab_runtime(self) -> Path:
        return self.p(self.paths.lab_runtime)

    @property
    def lab_build(self) -> Path:
        return self.p(self.paths.lab_build)

    @property
    def targets_dir(self) -> Path:
        return self.p(self.paths.targets)

    def port(self, name: str) -> int:
        return int(self.lab.ports[name])

    def url(self, name: str, scheme: str = "http") -> str:
        return f"{scheme}://{self.lab.host}:{self.port(name)}"


@functools.lru_cache(maxsize=1)
def get_settings() -> Settings:
    root = project_root()
    cfg_path = root / "configs" / "agent.yaml"
    raw: dict[str, Any] = {}
    if cfg_path.exists():
        raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    return Settings(
        root=root,
        llm=LLMSettings(**(raw.get("llm") or {})),
        paths=PathSettings(**(raw.get("paths") or {})),
        lab=LabSettings(**(raw.get("lab") or {})),
        raw=raw,
    )
