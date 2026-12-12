"""Core data models: findings, evidence records, run manifest, gate verdict."""
from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}


class Location(BaseModel):
    file: str
    line: int | None = None
    end_line: int | None = None
    snippet: str | None = None

    def short(self) -> str:
        return f"{self.file}:{self.line}" if self.line else self.file


class CWERef(BaseModel):
    id: str  # "CWE-321"
    name: str | None = None
    usage: str | None = None  # CWE mapping-notes usage: Allowed / Allowed-with-Review / Discouraged / Prohibited
    rationale: str | None = None
    source: str = "rule"  # rule | llm | retrieval | manual


class CVELink(BaseModel):
    cve_id: str
    component: str
    version: str | None = None
    applicability: Literal["applicable", "not_applicable", "unknown", "candidate"] = "candidate"
    reason: str | None = None
    method: str | None = None  # nvd_cpe | cve5_affected | llm_text | text_only
    cvss: float | None = None
    cvss_vector: str | None = None
    cwe_ids: list[str] = Field(default_factory=list)
    kev: bool = False
    kev_date_added: str | None = None
    published: str | None = None
    evidence_ids: list[str] = Field(default_factory=list)


class AttackRef(BaseModel):
    technique_id: str
    name: str | None = None
    tactics: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    rationale: str | None = None


class Remediation(BaseModel):
    remediation_id: str
    title: str | None = None
    patch_path: str | None = None
    source: str = "template"  # template | llm
    status: Literal["proposed", "applied", "verified", "failed"] = "proposed"
    retest_evidence_ids: list[str] = Field(default_factory=list)
    notes: str | None = None


class Finding(BaseModel):
    finding_id: str
    run_id: str
    track: Literal["A", "B", "C"]
    title: str
    weakness: str  # e.g. hardcoded_key, nonce_reuse, weak_prng ...
    description: str = ""
    target_id: str | None = None
    location: Location | None = None
    cwe: CWERef | None = None
    cves: list[CVELink] = Field(default_factory=list)
    attack: list[AttackRef] = Field(default_factory=list)
    severity: Severity = Severity.medium
    confidence: Literal["high", "medium", "low"] = "medium"
    evidence_ids: list[str] = Field(default_factory=list)
    detectors: list[str] = Field(default_factory=list)  # rule / test ids
    context: str | None = None  # e.g. teaching_demo
    grounding: Literal["supported", "unsupported", "unverified"] = "unverified"
    status: Literal["open", "remediated", "verified", "false_positive", "accepted_risk"] = "open"
    verification: Literal["candidate", "confirmed"] = "confirmed"
    remediation: Remediation | None = None
    requirement_ids: list[str] = Field(default_factory=list)  # SR-xx / CR-xx
    origin: str = "deterministic"  # deterministic | llm | hybrid
    extra: dict[str, Any] = Field(default_factory=dict)

    def key(self) -> tuple:
        """Dedup key: same weakness at the same place."""
        loc = self.location.short() if self.location else ""
        return (self.track, self.weakness, loc)


class EvidenceRecord(BaseModel):
    evidence_id: str
    run_id: str
    seq: int
    ts: str
    kind: str  # tool_call | observation | llm_turn | decision | note
    tool: str | None = None
    tool_version: str | None = None
    args: dict[str, Any] | None = None
    target_id: str | None = None
    summary: str = ""
    result_sha256: str
    result_path: str
    prev_hash: str
    hash: str


class GateVerdict(BaseModel):
    verdict: Literal["PASS", "CONDITIONAL", "FAIL"]
    reasons: list[str] = Field(default_factory=list)
    blocking_findings: list[str] = Field(default_factory=list)
    approved: bool = True
    approver: str = "auto (unconstrained)"


class RunManifest(BaseModel):
    run_id: str
    created_at: str
    finished_at: str | None = None
    target_id: str
    mode: str  # pipeline | agent | llm-only | hunt | remediate | eval
    status: str = "running"  # running | done | error
    policy_mode: str = "unconstrained"
    config_sha256: str | None = None
    tool_versions: dict[str, str] = Field(default_factory=dict)
    data_snapshots: dict[str, str] = Field(default_factory=dict)
    seeds: dict[str, int] = Field(default_factory=dict)
    model: str | None = None
    target_source_sha256: str | None = None
    target_info: dict[str, Any] = Field(default_factory=dict)  # environment, engagement, git commit, languages
    gate: GateVerdict | None = None
    usage: dict[str, Any] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)
    options: dict[str, Any] = Field(default_factory=dict)
