"""Target profiles: how the agent sees one authorized product (source, SBOM, service, telemetry).

Profiles live in configs/targets/*.yaml (hand-written or drafted by `t3 targets init`) and
lab/build/*/target.yaml (generated for mutated CryptoVault builds).

Real products: credentials are never written in a profile; string values may reference
environment variables as ${NAME}, resolved at request time (targets/client.py).
`authorized` and `engagement` are enforced by the policy guard and scoped HTTP tools.
"""
from __future__ import annotations

import fnmatch
import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from t3agent.core.config import Settings, get_settings
from t3agent.core.util import sha256_file, sha256_hex


class ApiOp(BaseModel):
    """One HTTP request template. Placeholders: "{name}" (test parameters, plus {rand} {i} {ts})
    and "${ENV_VAR}" (credentials, resolved at request time)."""

    method: str = "POST"
    path: str  # relative to service.base_url, or an absolute URL
    body: dict[str, Any] | None = None  # JSON body template
    form: dict[str, Any] | None = None  # form-encoded body template (instead of body)
    query: dict[str, Any] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    response: dict[str, str] = Field(default_factory=dict)  # logical field -> dotted JSON path, or $status / $header.X / $cookie.X / $text
    encoding: str = "b64"  # encoding of binary fields: b64 | hex
    auth: bool = True  # send the service credentials with this request


class Extract(BaseModel):
    """Where a value sits in an HTTP response, and how to turn it into bytes."""

    model_config = ConfigDict(populate_by_name=True)
    source: Literal["json", "header", "cookie", "regex", "text", "jwt_claim", "status"] = Field("json", alias="from")
    path: str | None = None  # dotted JSON path (json), claim name (jwt_claim, with `name` = header/cookie holding the JWT, default: json path)
    name: str | None = None  # header / cookie name
    regex: str | None = None  # applied to the response text (or to the extracted value); group 1 if present
    strip_prefix: str | None = None
    decode: Literal["auto", "text", "hex", "b64", "b64url"] = "auto"
    slice: list[int | None] | None = None  # [start, end) applied to the decoded bytes


class TokenUse(BaseModel):
    """How a token is presented to the service."""

    header: str | None = "Authorization"
    format: str = "Bearer {token}"
    cookie: str | None = None
    query: str | None = None


class LoginSpec(ApiOp):
    token: Extract | None = None  # where the token is in the login response; None = cookie session
    use_as: TokenUse = Field(default_factory=TokenUse)
    auth: bool = False


class OAuth2ClientCredentials(BaseModel):
    token_url: str
    client_id_env: str
    client_secret_env: str
    scope: str | None = None
    audience: str | None = None


class AuthSpec(BaseModel):
    type: Literal["none", "headers", "bearer", "basic", "login", "oauth2_client_credentials"] | None = None
    headers: dict[str, str] = Field(default_factory=dict)  # values may use ${ENV}
    token_env: str | None = None  # bearer
    username_env: str | None = None  # basic
    password_env: str | None = None
    login: LoginSpec | None = None
    oauth2: OAuth2ClientCredentials | None = None
    relogin_on: list[int] = Field(default_factory=lambda: [401])

    @model_validator(mode="after")
    def _infer_type(self) -> "AuthSpec":
        if self.type is None:
            self.type = ("login" if self.login else "oauth2_client_credentials" if self.oauth2 else "bearer" if self.token_env
                         else "basic" if self.username_env else "headers" if self.headers else "none")
        return self


class IdentitySpec(BaseModel):
    """One isolated test identity. Credentials stay in env vars referenced by ``auth``."""

    id: str
    role: str
    auth: AuthSpec
    description: str = ""
    tenant: str | None = None
    capabilities: list[str] = Field(default_factory=list)


class JwtSpec(BaseModel):
    """Status-code oracle for JWT tests on products that expose no verify API."""

    jwks_url: str | None = None
    protected: ApiOp | None = None  # a request that needs a valid token
    admin_check: ApiOp | None = None  # a read-only admin operation used as a privilege-impact oracle
    test_identity_id: str = ""  # non-admin identity used to obtain the valid-token control
    token_in: TokenUse = Field(default_factory=TokenUse)
    valid_if_status: list[int] = Field(default_factory=lambda: [200])
    expired_token_env: str | None = None  # an old, expired token captured by the tester
    weak_hs_secret_env: str | None = None  # known test secret used only to check HS256 forgery


class DPoPSpec(BaseModel):
    """DPoP (RFC 9449) oracle: a protected request and how to obtain a proof-bound token."""

    protected: ApiOp | None = None  # a request that needs a valid DPoP-bound token
    token_url: str | None = None  # OAuth2 client-credentials token endpoint (optional)
    client_id_env: str | None = None
    client_secret_env: str | None = None
    identity_id: str = ""  # logical test identity represented by the bound token/client
    scope: str | None = None
    access_token_env: str | None = None  # pre-provisioned DPoP-bound token (test account)
    key_env: str | None = None  # env var holding the token's private JWK (JSON), for the tests
    token_in: TokenUse = Field(default_factory=TokenUse)
    proof_header: str = "DPoP"
    valid_if_status: list[int] = Field(default_factory=lambda: [200])
    htu_origin: str | None = None  # expected htu origin when it differs from service.base_url (proxy)
    max_iat_age_s: int = 300


MaterialType = Literal["session", "csrf", "reset_token", "api_key", "otp", "token", "id", "nonce", "iv", "salt", "key", "other"]


class Sampler(BaseModel):
    """Collect many values of one security-relevant random/unique quantity from the product."""

    id: str
    material_type: MaterialType = "token"
    request: ApiOp
    extract: Extract
    count: int = 200
    concurrency: int = 1
    fresh_client: bool = False  # new HTTP client (no cookies) for every sample, e.g. session ids issued at login
    min_bits: int | None = None  # length policy; default by material type
    expected_bytes: int | None = None  # nonce / IV length (e.g. 12 for AES-GCM)
    key_scope: str | None = None  # nonce/IV: name of the key under which they must be unique
    plaintext_param: str | None = None  # template parameter holding the plaintext the request encrypts
    ciphertext: Extract | None = None  # where the ciphertext is (keystream-reuse proof when nonces repeat)
    restart_check: bool = False  # also compare values across a service restart (state-changing)


class CryptoApi(BaseModel):
    encrypt: ApiOp | None = None
    decrypt: ApiOp | None = None
    field_encrypt: ApiOp | None = None
    field_decrypt: ApiOp | None = None
    sign: ApiOp | None = None
    verify: ApiOp | None = None
    token_issue: ApiOp | None = None
    token_verify: ApiOp | None = None
    session: ApiOp | None = None
    key_info: ApiOp | None = None
    key_rotate: ApiOp | None = None
    aead: str = "AES-256-GCM"
    nonce_len: int = 12
    signature_alg: str = "ECDSA-P256-SHA256"
    default_key_id: str | None = None
    sign_key_id: str | None = None
    expired_key_id: str | None = None
    kat_module: str | None = None  # source file (relative to the first source path) exposing kat_function
    kat_function: str = "aead_encrypt"  # f(key, nonce, plaintext, aad) -> ciphertext||tag


class BusinessLogicProbe(BaseModel):
    """A configured concurrent/replay probe with an optional explicit cleanup operation."""

    id: str
    request: ApiOp
    identity_id: str = ""
    reset: ApiOp | None = None
    reset_identity_id: str = ""
    concurrency: int = 8
    expected_max_successes: int = 1


class CorsProbe(BaseModel):
    """Read-only cookie-authenticated endpoint used to prove credentialed CORS exposure."""

    request: ApiOp
    identity_id: str = ""
    untrusted_origin: str = "https://t3.invalid"


class ObjectFactory(BaseModel):
    """Create, read and clean up a disposable object owned by a configured test identity."""

    id: str
    object_type: str = "object"
    create: ApiOp
    create_identity_id: str = ""
    id_path: str = "id"  # dotted JSON path to the new object id in the create response
    read: ApiOp | None = None
    cleanup: ApiOp | None = None
    cleanup_identity_id: str = ""


class WritePolicy(BaseModel):
    """Operational guard for state-changing requests outside an owned lab fixture."""

    enabled: bool = False
    allowed_operations: list[str] = Field(default_factory=list)  # "POST /api/objects", "DELETE /api/objects/*"
    max_writes_per_run: int = 20
    approval_token_env: str | None = None


class Lifecycle(BaseModel):
    managed: str | None = None  # "lab:<service>" -> internal lab manager
    start: str | None = None  # shell commands for external products
    stop: str | None = None
    restart: str | None = None


class TLSSpec(BaseModel):
    host: str = "127.0.0.1"
    port: int = 443
    server_name: str | None = None
    ca_file: str | None = None


class ServiceSpec(BaseModel):
    base_url: str
    headers: dict[str, str] = Field(default_factory=dict)  # values may use ${ENV}
    auth: AuthSpec | None = None
    identities: list[IdentitySpec] = Field(default_factory=list)
    business_logic: list[BusinessLogicProbe] = Field(default_factory=list)
    cors_probe: CorsProbe | None = None
    cleanup_paths: list[str] = Field(default_factory=list)
    object_factories: list[ObjectFactory] = Field(default_factory=list)
    write_policy: WritePolicy = Field(default_factory=WritePolicy)
    verify_tls: bool | None = None  # None: off for the lab, on for every other environment
    ca_bundle: str | None = None
    client_cert: str | None = None  # mTLS
    client_key: str | None = None
    rate_limit_rps: float | None = None  # None = unlimited
    max_concurrency: int | None = None
    retry_429: int = 3  # retries on 429/503 honouring Retry-After
    health_path: str | None = None
    lifecycle: Lifecycle | None = None
    crypto_api: CryptoApi | None = None
    jwt: JwtSpec | None = None
    dpop: DPoPSpec | None = None
    samplers: list[Sampler] = Field(default_factory=list)
    tls: TLSSpec | None = None
    log_files: list[str] = Field(default_factory=list)
    log_command: str | None = None  # e.g. "kubectl -n app logs deploy/api --since=15m"
    timeout_s: float = 10.0


class ContextRule(BaseModel):
    glob: str
    context: str  # e.g. teaching_demo, attack_demo, test_code
    note: str | None = None


class GitSource(BaseModel):
    url: str
    ref: str | None = None  # branch / tag / commit; recorded as a commit SHA in the run manifest


class SourceSpec(BaseModel):
    paths: list[str] = Field(default_factory=list)
    git: GitSource | None = None  # cloned (shallow) into workspace/<target>/ and appended to paths
    languages: list[str] = Field(default_factory=lambda: ["python"])
    exclude: list[str] = Field(default_factory=lambda: [".venv", "__pycache__", ".git", "node_modules", "build", "*.egg-info"])
    context_rules: list[ContextRule] = Field(default_factory=list)


class SbomSource(BaseModel):
    type: Literal["requirements", "pip_freeze", "pom", "package_lock", "system", "manual", "cyclonedx", "spdx",
                  "poetry_lock", "pipfile_lock", "yarn_lock", "go_mod", "dpkg_status"]
    path: str | None = None
    components: list[dict[str, Any]] = Field(default_factory=list)


class TelemetrySource(BaseModel):
    type: Literal["kms_audit_jsonl", "cloudtrail_json", "auditd_raw", "k8s_audit", "vault_audit", "generic_jsonl",
                  "host_events_jsonl", "auditd", "otrf", "d4_dataset", "d1_events"]
    path: str  # file, directory or glob; .gz is read transparently
    name: str | None = None
    mapping: dict[str, str] = Field(default_factory=dict)  # generic_jsonl: schema field -> dotted path in the record
    note: str | None = None


class Engagement(BaseModel):
    """Rules of engagement for a real product. Recorded in the run manifest and report; not enforced."""

    authorization_ref: str | None = None  # letter / ticket that authorizes the test
    owner_contact: str | None = None
    scope_hosts: list[str] = Field(default_factory=list)
    scope_paths: list[str] = Field(default_factory=list)
    window: dict[str, str] | None = None  # {start, end} ISO-8601
    test_accounts: list[str] = Field(default_factory=list)  # account names only
    notes: str | None = None


class Assurance(BaseModel):
    required: list[str] = Field(default_factory=list)  # SR/CR ids that must be covered for a PASS


class TargetProfile(BaseModel):
    id: str
    name: str = ""
    description: str = ""
    kind: Literal["source", "service", "service+source", "telemetry"]
    authorized: bool = True
    owner: str | None = None
    environment: str = "lab"  # lab | staging | production | ...
    engagement: Engagement | None = None
    assurance: Assurance = Field(default_factory=Assurance)
    source: SourceSpec | None = None
    sbom: list[SbomSource] = Field(default_factory=list)
    service: ServiceSpec | None = None
    telemetry: list[TelemetrySource] = Field(default_factory=list)
    ground_truth: str | None = None  # path to ground-truth manifest (lab builds)
    tags: list[str] = Field(default_factory=list)
    profile_path: str | None = None

    # -- helpers -----------------------------------------------------------
    def resolve(self, rel: str, settings: Settings | None = None) -> Path:
        settings = settings or get_settings()
        p = Path(os.path.expanduser(rel))
        if p.is_absolute():
            return p
        return (settings.root / p).resolve()

    @property
    def is_lab(self) -> bool:
        return self.environment == "lab"

    def workspace_dir(self, settings: Settings | None = None) -> Path:
        settings = settings or get_settings()
        return settings.root / "workspace" / self.id

    def source_dirs(self, settings: Settings | None = None) -> list[Path]:
        if not self.source:
            return []
        dirs = [self.resolve(p, settings) for p in self.source.paths]
        if self.source.git:
            dirs.append(self.workspace_dir(settings) / "src")
        return dirs

    def iter_source_files(self, settings: Settings | None = None, max_size: int = 2_000_000):
        if not self.source:
            return
        excl = self.source.exclude
        for root in self.source_dirs(settings):
            if root.is_file():
                yield root
                continue
            if not root.exists():
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if not any(fnmatch.fnmatch(d, e) for e in excl))
                for fn in sorted(filenames):
                    if any(fnmatch.fnmatch(fn, e) for e in excl):
                        continue
                    p = Path(dirpath) / fn
                    try:
                        if p.is_symlink() or p.stat().st_size > max_size:
                            continue
                    except OSError:
                        continue
                    yield p

    def context_for(self, path: Path, settings: Settings | None = None) -> str | None:
        if not self.source:
            return None
        s = str(path)
        for rule in self.source.context_rules:
            if fnmatch.fnmatch(s, "*" + rule.glob) or fnmatch.fnmatch(path.name, rule.glob):
                return rule.context
        # Automatic fallback based on path relative to the target's source root (never matching /tmp/pytest-...)
        rel: Path | None = None
        try:
            rp = path.resolve()
            for root in self.source_dirs(settings):
                try:
                    rel = rp.relative_to(root.resolve())
                    break
                except ValueError:
                    continue
        except OSError:
            rel = None
        if rel is None:
            return None
        dirs = {p.lower() for p in rel.parts[:-1]}
        fname = rel.name.lower()
        if (
            dirs & {"test", "tests", "testing", "__tests__", "spec", "specs", "fixtures", "testdata"}
            or fnmatch.fnmatch(fname, "test_*.py")
            or fnmatch.fnmatch(fname, "*_test.py")
            or fnmatch.fnmatch(fname, "*_test.go")
            or fnmatch.fnmatch(fname, "*.test.js")
            or fnmatch.fnmatch(fname, "*.spec.js")
            or fnmatch.fnmatch(fname, "*.test.ts")
            or fnmatch.fnmatch(fname, "*.spec.ts")
        ):
            return "test_code"
        if dirs & {"docs", "doc", "examples", "example", "samples", "sample"}:
            return "teaching_demo"
        if dirs & {"vendor", "third_party"}:
            return "vendored"
        return None

    def source_hash(self, settings: Settings | None = None) -> str | None:
        if not self.source:
            return None
        parts = []
        for p in self.iter_source_files(settings):
            try:
                parts.append(f"{p}:{sha256_file(p)}")
            except OSError:
                continue
        return sha256_hex("\n".join(parts).encode())


def _profile_files(settings: Settings) -> list[Path]:
    files: list[Path] = []
    if settings.targets_dir.exists():
        files += sorted(f for f in settings.targets_dir.glob("*.yaml") if not f.name.startswith("_"))
    if settings.lab_build.exists():
        files += sorted(settings.lab_build.glob("*/target.yaml"))
    adhoc = settings.root / "workspace" / "targets"  # profiles created from targets named in a prompt
    if adhoc.exists():
        files += sorted(f for f in adhoc.glob("*.yaml") if not f.name.startswith("_"))
    return files


def load_profile_file(path: Path) -> TargetProfile:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    data["profile_path"] = str(path)
    return TargetProfile(**data)


def list_targets(settings: Settings | None = None) -> list[TargetProfile]:
    settings = settings or get_settings()
    out: dict[str, TargetProfile] = {}
    for f in _profile_files(settings):
        try:
            prof = load_profile_file(f)
        except Exception as e:  # pragma: no cover - reported by `t3 targets list`
            prof = TargetProfile(id=f.stem, kind="source", description=f"INVALID PROFILE: {e}", profile_path=str(f))
        out[prof.id] = prof
    return list(out.values())


def get_target(target_id: str, settings: Settings | None = None) -> TargetProfile:
    for t in list_targets(settings):
        if t.id == target_id:
            return t
    p = Path(target_id)
    if p.exists() and p.suffix in {".yaml", ".yml"}:
        return load_profile_file(p)
    raise KeyError(f"unknown target '{target_id}' (see `t3 targets list`)")
