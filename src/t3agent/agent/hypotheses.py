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
               plan: list[str] | None = None, blockers: list[str] | None = None, source: str = "rules",
               evidence_ids: list[str] | None = None) -> Hypothesis:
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
        evidence_ids=list(dict.fromkeys(evidence_ids or [])),
        source=source,
    )


def build_coverage(surface: SurfaceModel) -> list[CoverageCell]:
    """Build endpoint × identity × pack × object × observed-state cells."""
    identities = surface.identities or []
    object_nodes = surface.objects or []
    cells: list[CoverageCell] = []
    for endpoint in surface.endpoints:
        text = f"{endpoint.path} {' '.join(p.name for p in endpoint.params)}".lower()
        tags = set(endpoint.tags)
        packs = set()
        if "object-id" in tags or "admin" in tags:
            packs.add("authz")
        if "dpop" in text:
            packs.add("dpop")
        if any(x in text for x in ("jwt", "token", "jwks", "oauth")):
            packs.add("jwt")
        if "crypto" in tags or any(x in text for x in ("encrypt", "decrypt", "nonce", "key")):
            packs.add("crypto")
        if "state-changing" in tags:
            packs.add("business_logic")
        if "cors" in tags or "access-control-allow-origin" in endpoint.response_headers:
            packs.add("cors")
        if not packs:
            packs.add("surface")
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
                    for pack in sorted(packs):
                        cells.append(CoverageCell(
                            endpoint=f"{endpoint.method.upper()} {endpoint.path}",
                            pack=pack,
                            identity_id=identity_id,
                            object_id=object_node.id if object_node else None,
                            state=state,
                            status="untested",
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
    by_kind: dict[str, list[Endpoint]] = {"object": [], "object_write": [], "crypto": [], "dpop": [], "jwt": [],
                                           "admin": [], "state": [], "nonce": [], "cors": []}
    for endpoint in surface.endpoints:
        tags = set(endpoint.tags)
        text = f"{endpoint.path} {' '.join(p.name for p in endpoint.params)}".lower()
        if "object-id" in tags and endpoint.method.upper() in {"GET", "HEAD"}:
            by_kind["object"].append(endpoint)
        if "object-id" in tags and endpoint.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
            by_kind["object_write"].append(endpoint)
        if "crypto" in tags:
            by_kind["crypto"].append(endpoint)
        if "dpop" in text:
            by_kind["dpop"].append(endpoint)
        if any(x in text for x in ("jwt", "token", "jwks", "oauth")):
            by_kind["jwt"].append(endpoint)
        if ("admin" in tags or "admin" in text) and "state-changing" in tags:
            by_kind["admin"].append(endpoint)
        if "state-changing" in tags:
            by_kind["state"].append(endpoint)
        if "nonce" in text or "encrypt" in text:
            by_kind["nonce"].append(endpoint)
        if "cors" in tags or "access-control-allow-origin" in endpoint.response_headers:
            by_kind["cors"].append(endpoint)

    two_identities = len(identity_ids) >= 2
    for ep in by_kind["object"]:
        key = f"{ep.method.upper()} {ep.path}"
        owner_ids = [o.id for o in surface.objects if ep.path in o.endpoint_paths and o.owner_observed]
        blockers = [] if two_identities else ["configure at least two isolated test identities with separate credentials"]
        setup = [] if owner_ids else ["create a disposable object with the owner identity and register it via observe_object"]
        queue.hypotheses.append(_candidate(
            "authz.object_ownership",
            f"Check object-level authorization on {key}",
            "A principal other than the observed owner may be able to read the same object.",
            [key], impact=5, likelihood=4 if two_identities and owner_ids else 3 if two_identities else 2, cost=1,
            identities=identity_ids[:2], objects=owner_ids[:10],
            prerequisites=["two configured identities", "an object owned by the control identity", *setup],
            plan=[*(["Create a disposable object with the owner identity and register it with observe_object."] if setup else []),
                  "Use owner identity to fetch the observed object and save the response as control.",
                  "Use a second identity to request the exact same object twice.",
                  "Compare status and stable object content; only confirm if both cross-identity responses expose the control object."],
            blockers=blockers,
        ))

    for ep in by_kind["object_write"]:
        key = f"{ep.method.upper()} {ep.path}"
        owner_ids = [o.id for o in surface.objects if o.owner_observed]
        blockers = []
        if not two_identities:
            blockers.append("configure at least two isolated test identities with separate credentials")
        if not (allow_state_change or is_lab):
            blockers.append("state-changing object probes require lab scope or explicit allow_state_change")
        setup = [] if owner_ids else ["create a disposable object with the owner identity and register it"]
        queue.hypotheses.append(_candidate(
            "authz.object_mutation",
            f"Check object mutation authorization on {key}",
            "A principal other than the observed owner may be able to modify the object and change its state.",
            [key], impact=5, likelihood=3 if two_identities and owner_ids else 2, cost=3,
            identities=identity_ids[:2], objects=owner_ids[:10],
            prerequisites=["two configured identities", "an owner-observed disposable object",
                          "a reversible mutation followed by a configured cleanup", *setup],
            plan=[*(["Create a disposable object with the owner identity and register it."] if setup else []),
                  "Capture the owner's baseline read and the selected effect field.",
                  "Repeat the same mutation twice as one other configured identity.",
                  "Run the configured cleanup, read the object again, and call validate_object_mutation with all evidence ids."],
            blockers=blockers,
        ))

    for ep in by_kind["admin"]:
        key = f"{ep.method.upper()} {ep.path}"
        admin_ids = [i.id for i in surface.identities if i.role.lower() == "admin"]
        disposable_objects = [o.id for o in surface.objects if o.owner_observed and o.owner_identity_id in admin_ids]
        blockers = []
        if "admin" not in role_names.values() or not any(r != "admin" for r in role_names.values()):
            blockers.append("configure one admin and one non-admin test identity")
        if ep.method.upper() not in {"GET", "HEAD", "OPTIONS"} and not (allow_state_change or is_lab):
            blockers.append("state-changing admin checks require lab scope or explicit allow_state_change")
        setup = [] if disposable_objects or "object-id" not in ep.tags else ["create a disposable object with the admin identity and register it via observe_object"]
        queue.hypotheses.append(_candidate(
            "authz.role_boundary", f"Check role enforcement on {key}",
            "A non-admin identity may reach an operation intended for administrators.",
            [key], impact=5, likelihood=3 if not blockers else 1, cost=2, identities=identity_ids,
            objects=disposable_objects[:10],
            prerequisites=["admin and non-admin test identities", "admin-created disposable object", "configured cleanup path", *setup],
            plan=[*(["Create a disposable object with the admin identity and register it with observe_object."] if setup else []),
                  "Record an admin control request for the same object and state.",
                  "Repeat the operation as the non-admin identity only when its effect is reversible and explicitly allowed.",
                  "Call the configured cleanup operation, then validate with validate_role_boundary."],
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

    for ep in by_kind["cors"]:
        key = f"{ep.method.upper()} {ep.path}"
        queue.hypotheses.append(_candidate(
            "cors.credentialed_origin", f"Check credentialed origin trust on {key}",
            "The service may reflect an untrusted Origin while allowing credentials.",
            [key], impact=4, likelihood=2, cost=1,
            prerequisites=["read-only endpoint", "untrusted Origin value"],
            plan=["Request the observed endpoint with Origin: https://t3.invalid.",
                  "Record Access-Control-Allow-Origin and Access-Control-Allow-Credentials.",
                  "Confirm only if the arbitrary origin is reflected together with credentials=true."],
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
        decrypt_ep = next((ep for ep in by_kind["crypto"] if "decrypt" in ep.path.lower()), by_kind["crypto"][0])
        endpoints = [f"{ep.method.upper()} {ep.path}" for ep in (by_kind["object"][:1] + [decrypt_ep])]
        blockers = [] if two_identities else ["needs two identities and an observed owned object"]
        queue.hypotheses.append(_candidate(
            "chain.idor_to_crypto", "Test cross-user object access through a crypto operation",
            "An object ownership bypass may expose key material to a decryption or signing operation.",
            endpoints, impact=5, likelihood=4 if object_ids else 3 if two_identities else 2, cost=3,
            identities=identity_ids[:2], objects=object_ids[:10],
            prerequisites=["confirmed cross-identity object access", "crypto operation accepts an object reference"],
            plan=["Validate owner versus second-identity access to one test key object.",
                  "Use only that observed test key ID in the configured crypto operation.",
                  "Prove access to protected test plaintext, then clean up the object."],
            blockers=blockers,
        ))

    # Client-bundle intelligence is evidence about code the product ships, not proof that the
    # runtime path is reachable or exploitable.  It earns a high-priority hypothesis (and, for
    # unambiguous secrets/misuse, a separate deterministic finding) but never an automatic
    # confirmation on its own.
    js = surface.js_intel or {}
    js_evidence = [str(js["evidence_id"])] if js.get("evidence_id") else []
    crypto_keys = [f"{ep.method.upper()} {ep.path}" for ep in (by_kind["crypto"] + by_kind["nonce"])][:12]
    auth_keys = [f"{ep.method.upper()} {ep.path}" for ep in (by_kind["jwt"] + by_kind["dpop"])][:12]
    js_profiles = {
        "weak_rng": {
            "kind": "client.nonce_predictability", "impact": 5, "likelihood": 4 if crypto_keys else 3, "cost": 2,
            "title": "Verify a predictable client nonce/token reaches the server",
            "statement": "The client bundle uses Math.random() to build a security value; if that value is accepted by an observed cryptographic operation, its entropy is predictable.",
            "plan": ["Identify the request field that carries the value generated with Math.random().",
                     "Capture 3-5 fresh values through the observed crypto/nonce operation and compare them for repeats or a predictable pattern.",
                     "Only create a finding when the server accepts the predictable value and a second sample confirms the pattern."],
        },
        "timestamp_seed": {
            "kind": "client.timestamp_predictability", "impact": 5, "likelihood": 3, "cost": 2,
            "title": "Verify clock-derived client nonce/token handling",
            "statement": "A security value is derived from a clock reading, so two requests in the same time window may collide or be predictable.",
            "plan": ["Locate the request field fed by Date.now()/performance.now().",
                     "Collect repeated samples in one window and compare the server-visible values.",
                     "Confirm only if the server accepts a colliding or predicted value."],
        },
        "static_iv": {
            "kind": "client.static_iv", "impact": 5, "likelihood": 4, "cost": 1,
            "title": "Verify a literal client IV/nonce is used by the server operation",
            "statement": "A client bundle assigns a literal IV/nonce in a cryptographic context; reusing it under one key would break confidentiality.",
            "plan": ["Map the literal IV to the request field and key identifier.",
                     "Encrypt the same test plaintext twice through the configured test operation.",
                     "Confirm only if both responses use the same IV/nonce and the same key."],
        },
        "hardcoded_key": {
            "kind": "client.hardcoded_key", "impact": 5, "likelihood": 4, "cost": 1,
            "title": "Verify the impact of a key/secret literal shipped in client code",
            "statement": "A key or secret literal is used in a cryptographic context in a browser bundle; anyone who downloads the bundle can read it.",
            "plan": ["Determine whether the literal is a public value (for example a publishable key) or a secret.",
                     "Use only test-owned data to check whether the server accepts an operation protected by that literal.",
                     "Do not reuse any real credential and do not test against third-party origins."],
        },
        "secret_in_source": {
            "kind": "client.secret_in_bundle", "impact": 5, "likelihood": 4, "cost": 1,
            "title": "Assess a credential shipped in a browser bundle",
            "statement": "A credential-like value is present in a client asset; the next step is to classify whether it is public or grants server-side authority.",
            "plan": ["Classify the credential by type and scope without using it against third-party services.",
                     "Check for an in-scope, test-owned operation whose response proves the authority.",
                     "Never copy the value into notes, reports or git."],
        },
        "private_key_file": {
            "kind": "client.private_key", "impact": 5, "likelihood": 5, "cost": 1,
            "title": "Assess a private key block shipped to the browser",
            "statement": "A private key is embedded in a client bundle, so the corresponding public identity can be impersonated by anyone.",
            "plan": ["Identify the key type and public fingerprint without using the private material.",
                     "Check whether an in-scope test endpoint relies on that key.",
                     "Report the exposure; do not sign production traffic with the key."],
        },
        "ecb_mode": {
            "kind": "client.ecb_mode", "impact": 4, "likelihood": 4, "cost": 1,
            "title": "Verify block-pattern leakage from client-side ECB",
            "statement": "The bundle selects ECB mode; identical plaintext blocks can produce identical ciphertext blocks.",
            "plan": ["Encrypt two identical test blocks through the in-scope operation.",
                     "Compare ciphertext block patterns.",
                     "Confirm only with a known test plaintext and a repeat."],
        },
        "jwt_no_verify": {
            "kind": "client.jwt_verification", "impact": 5, "likelihood": 4, "cost": 2,
            "title": "Verify a client bundle that disables JWT verification",
            "statement": "The client disables or bypasses JWT verification; the server-side trust decision still needs proof.",
            "plan": ["Obtain a valid test token from a configured identity.",
                     "Mutate one claim/signature and call the protected endpoint twice.",
                     "Confirm only if the protected action succeeds on both repeats."],
        },
        "token_storage": {
            "kind": "client.token_storage", "impact": 3, "likelihood": 2, "cost": 2,
            "title": "Assess token material written to browser storage",
            "statement": "A token or key is written to localStorage/sessionStorage; the security impact depends on script injection and token scope.",
            "plan": ["Classify the stored value and whether it is an access token, refresh token or public identifier.",
                     "Check the token's scope and lifetime with a configured test identity.",
                     "Treat this as a hardening signal unless an injection path exposes the value."],
        },
        "dpop_exportable": {
            "kind": "client.dpop_key_export", "impact": 4, "likelihood": 3, "cost": 2,
            "title": "Assess an exportable DPoP/signing key in the browser",
            "statement": "A generated signing key is marked extractable, so script running in the origin could export the proof key.",
            "plan": ["Confirm the key is used for DPoP or request signing.",
                     "Check whether the exported proof can be replayed by a second client.",
                     "Require a valid proof control before interpreting mutations."],
        },
    }
    seen_client_kinds: set[str] = set()
    for signal in js.get("signals") or []:
        if not isinstance(signal, dict):
            continue
        kind = str(signal.get("kind") or "")
        profile = js_profiles.get(kind)
        if not profile or kind in seen_client_kinds:
            continue
        seen_client_kinds.add(kind)
        endpoints: list[str] = []
        if kind in {"weak_rng", "timestamp_seed", "static_iv", "ecb_mode"}:
            endpoints = crypto_keys
        elif kind in {"jwt_no_verify", "token_storage", "dpop_exportable"}:
            endpoints = auth_keys or crypto_keys
        queue.hypotheses.append(_candidate(
            profile["kind"], profile["title"], profile["statement"], endpoints,
            impact=profile["impact"], likelihood=profile["likelihood"], cost=profile["cost"],
            prerequisites=[f"client signal '{kind}' in {signal.get('asset') or 'a downloaded asset'}",
                           "a reachable in-scope operation that consumes the value"],
            plan=profile["plan"],
            evidence_ids=js_evidence or ([str(signal["evidence_id"])] if signal.get("evidence_id") else []),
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
                    evidence_ids: list[str], pack: str = "general", state: str | None = None) -> None:
    match = next((c for c in queue.coverage
                  if c.endpoint == endpoint and c.identity_id == identity_id and c.pack == pack
                  and c.object_id == object_id and (state is None or c.state == state)), None)
    if match is None:
        queue.coverage.append(CoverageCell(endpoint=endpoint, pack=pack, identity_id=identity_id,
                                           object_id=object_id, state=state, status=status, reason=reason,
                                           evidence_ids=evidence_ids))
    else:
        match.status = status
        match.reason = reason
        match.evidence_ids = list(dict.fromkeys(match.evidence_ids + evidence_ids))
