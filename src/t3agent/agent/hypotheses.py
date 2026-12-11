"""Deterministic hypothesis queue and coverage model for stateful black-box discovery.

Rules propose work; the LLM may add hypotheses and choose pivots, while validators alone can
promote a hypothesis to confirmed and create a finding.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from t3agent.targets.surface import CoverageCell, Endpoint, SurfaceModel

HypothesisStatus = Literal["pending", "planned", "blocked", "skipped", "tested", "confirmed", "rejected"]


class Hypothesis(BaseModel):
    hypothesis_id: str
    kind: str
    title: str
    statement: str
    endpoint_keys: list[str] = Field(default_factory=list)
    identity_ids: list[str] = Field(default_factory=list)
    object_ids: list[str] = Field(default_factory=list)
    states: list[str] = Field(default_factory=list)
    impact: int = Field(ge=1, le=5)
    likelihood: int = Field(ge=1, le=5)
    cost: int = Field(ge=1, le=5)
    priority: float
    prerequisites: list[str] = Field(default_factory=list)
    plan: list[str] = Field(default_factory=list)
    status: HypothesisStatus = "pending"
    blockers: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    validation: dict[str, Any] = Field(default_factory=dict)
    source: str = "rules"


class HypothesisQueue(BaseModel):
    target_id: str
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    coverage: list[CoverageCell] = Field(default_factory=list)


def _hypothesis_id(kind: str, endpoints: list[str], identity_ids: list[str] | None = None) -> str:
    source = "|".join([kind, *sorted(endpoints), *(identity_ids or [])])
    return "H-" + hashlib.sha256(source.encode()).hexdigest()[:12]


def _candidate(kind: str, title: str, statement: str, endpoints: list[str], *, impact: int, likelihood: int,
               cost: int, identities: list[str] | None = None, objects: list[str] | None = None,
               states: list[str] | None = None, prerequisites: list[str] | None = None,
               plan: list[str] | None = None, blockers: list[str] | None = None, source: str = "rules") -> Hypothesis:
    return Hypothesis(
        hypothesis_id=_hypothesis_id(kind, endpoints, identities),
        kind=kind,
        title=title,
        statement=statement,
        endpoint_keys=endpoints,
        identity_ids=identities or [],
        object_ids=objects or [],
        states=states or [],
        impact=impact,
        likelihood=likelihood,
        cost=cost,
        priority=round(impact * likelihood / cost, 2),
        prerequisites=prerequisites or [],
        plan=plan or [],
        blockers=blockers or [],
        status="blocked" if blockers else "pending",
        source=source,
    )


def build_coverage(surface: SurfaceModel) -> list[CoverageCell]:
    """Build endpoint × identity × object × observed-state cells with explicit untested status."""
    identities = surface.identities or []
    object_nodes = surface.objects or []
    cells: list[CoverageCell] = []
    for endpoint in surface.endpoints:
        relevant_objects = object_nodes if "object-id" in endpoint.tags else [None]
        matching_states = sorted({
            step.state_after or step.state_before or "observed"
            for flow in surface.workflows
            for step in flow.steps
            if step.path == endpoint.path
        }) or ["observed"]
        principal_ids = [i.id for i in identities] or [None]
        for identity_id in principal_ids:
            for object_node in relevant_objects:
                for state in matching_states:
                    cells.append(CoverageCell(
                        endpoint=f"{endpoint.method.upper()} {endpoint.path}",
                        identity_id=identity_id,
                        object_id=object_node.id if object_node else None,
                        state=state,
                        status="skipped",
                        reason="not tested yet",
                    ))
                    if len(cells) >= 20_000:
                        return cells
    return cells


def generate_hypotheses(surface: SurfaceModel, *, allow_state_change: bool = False, is_lab: bool = False) -> HypothesisQueue:
    """Propose high-value tests from observed endpoints, configured identities, objects and flows."""
    queue = HypothesisQueue(target_id=surface.target_id, coverage=build_coverage(surface))
    identity_ids = [i.id for i in surface.identities]
    role_names = {i.id: i.role.lower() for i in surface.identities}
    object_ids = [o.id for o in surface.objects]
    by_kind: dict[str, list[Endpoint]] = {"object": [], "crypto": [], "dpop": [], "jwt": [], "admin": [], "state": [], "nonce": []}
    for endpoint in surface.endpoints:
        tags = set(endpoint.tags)
        text = f"{endpoint.path} {' '.join(p.name for p in endpoint.params)}".lower()
        if "object-id" in tags:
            by_kind["object"].append(endpoint)
        if "crypto" in tags:
            by_kind["crypto"].append(endpoint)
        if "dpop" in text:
            by_kind["dpop"].append(endpoint)
        if any(x in text for x in ("jwt", "token", "jwks", "oauth")):
            by_kind["jwt"].append(endpoint)
        if "admin" in tags or "admin" in text:
            by_kind["admin"].append(endpoint)
        if "state-changing" in tags:
            by_kind["state"].append(endpoint)
        if "nonce" in text or "encrypt" in text:
            by_kind["nonce"].append(endpoint)

    two_identities = len(identity_ids) >= 2
    for ep in by_kind["object"]:
        key = f"{ep.method.upper()} {ep.path}"
        owner_ids = [o.id for o in surface.objects if ep.path in o.endpoint_paths]
        blockers = []
        if not two_identities:
            blockers.append("configure at least two isolated test identities with separate credentials")
        if not owner_ids:
            blockers.append("record a workflow that creates or observes a test object")
        queue.hypotheses.append(_candidate(
            "authz.object_ownership",
            f"Check object-level authorization on {key}",
            "A principal other than the observed owner may be able to read the same object.",
            [key], impact=5, likelihood=4 if two_identities and owner_ids else 2, cost=1,
            identities=identity_ids[:2], objects=owner_ids[:10],
            prerequisites=["two configured identities", "an object owned by the control identity"],
            plan=["Use owner identity to fetch the observed object and save the response as control.",
                  "Use a second identity to request the exact same object twice.",
                  "Compare status and stable object content; only confirm if both cross-identity responses expose the control object."],
            blockers=blockers,
        ))

    for ep in by_kind["admin"]:
        key = f"{ep.method.upper()} {ep.path}"
        blockers = [] if "admin" in role_names.values() and any(r != "admin" for r in role_names.values()) else ["configure one admin and one non-admin test identity"]
        queue.hypotheses.append(_candidate(
            "authz.role_boundary", f"Check role enforcement on {key}",
            "A non-admin identity may reach an operation intended for administrators.",
            [key], impact=5, likelihood=3 if not blockers else 1, cost=2, identities=identity_ids,
            prerequisites=["admin and non-admin test identities", "reversible test object or read-only endpoint"],
            plan=["Record an admin control request for the same object and state.",
                  "Repeat the operation as the non-admin identity only when its effect is reversible and explicitly allowed.",
                  "Compare the authorization outcome and resulting state."],
            blockers=blockers,
        ))

    for ep in by_kind["dpop"]:
        key = f"{ep.method.upper()} {ep.path}"
        queue.hypotheses.append(_candidate(
            "dpop.replay", f"Check DPoP replay handling on {key}",
            "The service may accept the same signed proof more than once.",
            [key], impact=5, likelihood=3, cost=2,
            prerequisites=["DPoP-bound test token and its private test key", "valid proof control"],
            plan=["Establish that a fresh valid proof is accepted.",
                  "Send the exact same proof and request again.",
                  "Repeat once; confirm only if the replay is accepted after the valid control."],
        ))

    for ep in by_kind["nonce"]:
        key = f"{ep.method.upper()} {ep.path}"
        queue.hypotheses.append(_candidate(
            "crypto.nonce_uniqueness", f"Check nonce uniqueness on {key}",
            "Repeated or concurrent encryptions may reuse a nonce under one key.",
            [key], impact=5, likelihood=3, cost=3,
            prerequisites=["test encryption operation", "known test plaintext", "responses expose nonce and ciphertext"],
            plan=["Collect repeated encryptions under the same test key.",
                  "Compare nonce values; on collision compare ciphertexts for the known plaintexts.",
                  "Repeat a collision to validate the observation before confirming."],
        ))

    for ep in by_kind["jwt"]:
        key = f"{ep.method.upper()} {ep.path}"
        queue.hypotheses.append(_candidate(
            "authn.jwt_verification", f"Check token verification on {key}",
            "The endpoint may accept a token with altered claims or an unexpected signing algorithm.",
            [key], impact=5, likelihood=2, cost=2,
            prerequisites=["valid test token", "protected endpoint status oracle"],
            plan=["Confirm the valid token is accepted.",
                  "Mutate one claim or algorithm while preserving the request shape.",
                  "Confirm only if the protected action succeeds on two repeat attempts."],
        ))

    for ep in by_kind["state"]:
        key = f"{ep.method.upper()} {ep.path}"
        blocked = [] if (allow_state_change or is_lab) else ["state-changing probes require lab scope or explicit allow_state_change"]
        queue.hypotheses.append(_candidate(
            "logic.replay_order", f"Check replay and ordering on {key}",
            "Repeating or reordering a state transition may bypass a one-time or prerequisite check.",
            [key], impact=4, likelihood=2, cost=4,
            states=[step.state_after or "observed" for flow in surface.workflows for step in flow.steps if step.path == ep.path],
            prerequisites=["recorded workflow with a reversible test state", "explicit state-change authorization"],
            plan=["Capture the normal transition sequence and its resulting state.",
                  "Replay or skip exactly one step against a disposable test object.",
                  "Restore or delete the test object and compare the final state with the control."],
            blockers=blocked,
        ))

    # A candidate chain is useful only when both an object-scoped key endpoint and a crypto
    # operation are actually observed. It remains a hypothesis until each link is validated.
    if by_kind["object"] and by_kind["crypto"]:
        endpoints = [f"{ep.method.upper()} {ep.path}" for ep in (by_kind["object"][:1] + by_kind["crypto"][:1])]
        blockers = [] if two_identities and object_ids else ["needs two identities and an observed owned object"]
        queue.hypotheses.append(_candidate(
            "chain.idor_to_crypto", "Test cross-user object access through a crypto operation",
            "An object ownership bypass may expose key material to a decryption or signing operation.",
            endpoints, impact=5, likelihood=2 if blockers else 4, cost=3,
            identities=identity_ids[:2], objects=object_ids[:10],
            prerequisites=["confirmed cross-identity object access", "crypto operation accepts an object reference"],
            plan=["Validate owner versus second-identity access to one test key object.",
                  "Use only that observed test key ID in the configured crypto operation.",
                  "Prove access to protected test plaintext, then clean up the object."],
            blockers=blockers,
        ))

    queue.hypotheses.sort(key=lambda h: (-h.priority, h.hypothesis_id))
    return queue


def merge_hypothesis(queue: HypothesisQueue, hypothesis: Hypothesis) -> HypothesisQueue:
    for i, current in enumerate(queue.hypotheses):
        if current.hypothesis_id == hypothesis.hypothesis_id:
            queue.hypotheses[i] = hypothesis
            break
    else:
        queue.hypotheses.append(hypothesis)
    queue.hypotheses.sort(key=lambda h: (-h.priority, h.hypothesis_id))
    return queue


def update_coverage(queue: HypothesisQueue, *, endpoint: str, identity_id: str, object_id: str | None,
                    status: Literal["tested", "blocked", "skipped"], reason: str,
                    evidence_ids: list[str]) -> None:
    match = next((c for c in queue.coverage
                  if c.endpoint == endpoint and c.identity_id == identity_id and c.object_id == object_id), None)
    if match is None:
        queue.coverage.append(CoverageCell(endpoint=endpoint, identity_id=identity_id, object_id=object_id,
                                           status=status, reason=reason, evidence_ids=evidence_ids))
    else:
        match.status = status
        match.reason = reason
        match.evidence_ids = list(dict.fromkeys(match.evidence_ids + evidence_ids))
