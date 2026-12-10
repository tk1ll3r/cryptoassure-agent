"""Onboarding a real product: draft a target profile from what the team already has (OpenAPI
document, source tree / git URL, log exports), then check that every part of it works.

`draft_profile` sends nothing except the GET for a remote OpenAPI document. The draft is a
starting point: the tester fills in the engagement, credentials' environment variable names
and anything the OpenAPI document cannot say (session cookies, encrypted blobs).

`check_profile` sends a handful of requests (TLS handshake, health, one login, the protected
request with and without the token, the JWKS, two requests per sampler) and reads the logs;
it prints names and shapes of values, never the values of credentials or tokens.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from t3agent.tools.sbom import LOCKFILES
from t3agent.tools.static.languages import EXT_LANG, rule_packs

SKIP_DIRS = {".git", "node_modules", "vendor", "third_party", ".venv", "venv", "dist", "build", "target", "__pycache__", ".tox", ".mypy_cache"}
DEFAULT_CONTEXT_RULES = [
    {"glob": "*/tests/*", "context": "test_code"}, {"glob": "*/test/*", "context": "test_code"}, {"glob": "*_test.go", "context": "test_code"},
    {"glob": "*.spec.ts", "context": "test_code"}, {"glob": "*.test.js", "context": "test_code"}, {"glob": "test_*.py", "context": "test_code"},
    {"glob": "*/examples/*", "context": "teaching_demo"}, {"glob": "*/docs/*", "context": "teaching_demo"},
]
HEALTH_PATHS = ("/healthz", "/health", "/livez", "/readyz", "/status", "/ping", "/api/health", "/actuator/health")
ME_PATHS = re.compile(r"/(me|whoami|user|profile|account|userinfo|session)$", re.I)
LOGIN_PATHS = re.compile(r"(login|signin|sign-in|authenticate|session|auth/token|token)$", re.I)
USER_FIELDS = re.compile(r"^(username|user|email|login|user_name|userName|account)$", re.I)
PASS_FIELDS = re.compile(r"^(password|passwd|pass|pwd)$", re.I)
TOKEN_FIELDS = ("access_token", "accessToken", "token", "id_token", "jwt")
CIPHER_FIELDS = re.compile(r"^(data|ciphertext|encrypted|enc|blob|sealed|payload)$", re.I)


# ------------------------------------------------------------------ OpenAPI helpers
def load_openapi(src: str, base_url: str | None = None, verify: Any = True) -> dict[str, Any]:
    if re.match(r"https?://", src) or (src.startswith("/") and base_url and not Path(src).exists()):
        import httpx

        url = src if src.startswith("http") else base_url.rstrip("/") + src
        r = httpx.get(url, verify=verify, timeout=20)
        r.raise_for_status()
        text = r.text
    else:
        text = Path(os.path.expanduser(src)).read_text(encoding="utf-8")
    return json.loads(text) if text.lstrip().startswith("{") else yaml.safe_load(text)


def _deref(doc: dict[str, Any], node: Any, depth: int = 0) -> Any:
    if depth > 12 or not isinstance(node, dict):
        return node
    if "$ref" in node:
        cur: Any = doc
        for part in node["$ref"].lstrip("#/").split("/"):
            cur = cur.get(part, {}) if isinstance(cur, dict) else {}
        return _deref(doc, cur, depth + 1)
    for comb in ("allOf", "anyOf", "oneOf"):
        if comb in node:
            props: dict[str, Any] = {}
            for sub in node[comb]:
                props.update((_deref(doc, sub, depth + 1) or {}).get("properties", {}))
            if props:
                return {"type": "object", "properties": props}
    return node


def _props(doc: dict[str, Any], schema: Any) -> dict[str, Any]:
    s = _deref(doc, schema or {})
    return {k: _deref(doc, v) for k, v in (s.get("properties") or {}).items()} if isinstance(s, dict) else {}


def _json_schema(doc: dict[str, Any], content: dict[str, Any] | None) -> Any:
    content = content or {}
    for ct in ("application/json", "application/problem+json", "*/*"):
        if ct in content:
            return content[ct].get("schema")
    return next((v.get("schema") for k, v in content.items() if "json" in k), None)


def operations(doc: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    global_sec = doc.get("security")
    for path, item in (doc.get("paths") or {}).items():
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            resp = op.get("responses") or {}
            ok = next((resp[c] for c in ("200", "201", "202") if c in resp), None)
            req_schema = _json_schema(doc, ((op.get("requestBody") or {}).get("content")))
            form_schema = ((op.get("requestBody") or {}).get("content") or {}).get("application/x-www-form-urlencoded", {}).get("schema")
            out.append({"method": method.upper(), "path": path, "summary": op.get("summary") or op.get("operationId") or "",
                        "secured": bool(op.get("security", global_sec)) or "401" in resp or "403" in resp,
                        "has_path_params": "{" in path,
                        "request": _props(doc, req_schema) if req_schema else {}, "required": (_deref(doc, req_schema or {}) or {}).get("required", []),
                        "form": _props(doc, form_schema) if form_schema else {},
                        "response": _props(doc, _json_schema(doc, (ok or {}).get("content")))})
    return out


def classify_field(name: str, path: str) -> str | None:
    n, p = name.lower(), path.lower()
    if n in ("access_token", "accesstoken", "id_token", "idtoken", "jwt", "token_type", "expires_in"):
        return None  # signed tokens: covered by the JWT tests
    if re.search(r"csrf|xsrf", n):
        return "csrf"
    if re.search(r"api_?key|apikey|client_secret|secret_key", n):
        return "api_key"
    if re.search(r"(^|_)(otp|totp|mfa_code|verification_code)($|_)", n):
        return "otp"
    if re.search(r"(^|_)(nonce|iv)($|_)", n):
        return "nonce"
    if re.search(r"session|(^|_)sid($|_)", n):
        return "session"
    if re.search(r"token|secret|code", n) and re.search(r"reset|recover|forgot|password", p):
        return "reset_token"
    if re.search(r"refresh_token|(^|_)token$|secret", n):
        return "token"
    return None


def _template_value(name: str, schema: dict[str, Any], prefix: str) -> Any:
    if USER_FIELDS.match(name):
        return f"${{{prefix}_USER}}"
    if PASS_FIELDS.match(name):
        return f"${{{prefix}_PASS}}"
    t = (schema or {}).get("type")
    if t == "integer":
        return 1
    if t == "boolean":
        return False
    if "email" in name.lower() or (schema or {}).get("format") == "email":
        return "t3-{rand}@example.invalid"
    return "t3-{rand}"


def _body(op: dict[str, Any], prefix: str) -> dict[str, Any] | None:
    fields = op["request"] or op["form"]
    if not fields:
        return None
    req = set(op["required"]) or set(fields)
    return {k: _template_value(k, v, prefix) for k, v in fields.items() if k in req}


# ------------------------------------------------------------------ source / logs
def scan_source(paths: list[Path], max_files: int = 200_000) -> dict[str, Any]:
    langs: dict[str, int] = {}
    locks: list[dict[str, str]] = []
    n = 0
    for root in paths:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
            depth = len(Path(dirpath).relative_to(root).parts)
            for fn in filenames:
                n += 1
                if n > max_files:
                    break
                lang = EXT_LANG.get(Path(fn).suffix.lower())
                if lang:
                    langs[lang] = langs.get(lang, 0) + 1
                if fn in LOCKFILES and depth <= 3:
                    locks.append({"type": LOCKFILES[fn], "path": str(Path(dirpath) / fn)})
                elif fn.startswith("requirements") and fn.endswith(".txt") and depth <= 2:
                    locks.append({"type": "requirements", "path": str(Path(dirpath) / fn)})
    return {"languages": dict(sorted(langs.items(), key=lambda kv: -kv[1])), "sbom": locks}


GENERIC_KEYS = {
    "ts": ("time", "timestamp", "@timestamp", "ts", "eventTime", "date", "datetime", "created_at"),
    "principal": ("user", "username", "principal", "actor", "sub", "user_id", "userId", "account"),
    "action": ("event", "action", "eventName", "operation", "op", "type", "event_type"),
    "result": ("outcome", "result", "status", "success"),
    "source_ip": ("ip", "client_ip", "remote_addr", "source_ip", "sourceIPAddress", "src_ip", "remote_ip"),
    "user_agent": ("ua", "user_agent", "userAgent", "http_user_agent"),
    "resource": ("key_id", "resource", "object", "resource_id", "keyId", "target"),
    "host": ("host", "hostname", "node"),
}


def sniff_log(path: str) -> dict[str, Any]:
    """Guess the telemetry type of a log export from its first record."""
    from t3agent.tools.telemetry.normalize import expand, open_text

    files = expand(path)
    if not files:
        return {"type": None, "reason": "no file matches"}
    with open_text(files[0]) as fh:
        head = fh.read(65536)
    first = head.lstrip().split("\n", 1)[0]
    if re.match(r"(node=\S+ )?type=\S+ msg=audit\(", first):
        return {"type": "auditd_raw"}
    try:
        obj = json.loads(first)
    except json.JSONDecodeError:
        try:
            obj = json.loads(head)
        except json.JSONDecodeError:
            return {"type": "text", "reason": "not JSON: treated as an application log (service.log_files)"}
    if isinstance(obj, dict) and isinstance(obj.get("Records"), list):
        obj = obj["Records"][0] if obj["Records"] else {}
        return {"type": "cloudtrail_json"}
    if not isinstance(obj, dict):
        return {"type": None, "reason": "first record is not an object"}
    if "eventSource" in obj and "eventName" in obj and "userIdentity" in obj:
        return {"type": "cloudtrail_json"}
    if obj.get("apiVersion", "").startswith("audit.k8s.io") or ("auditID" in obj and "verb" in obj):
        return {"type": "k8s_audit"}
    if obj.get("type") in ("request", "response") and isinstance(obj.get("request"), dict):
        return {"type": "vault_audit"}
    if "eventSource" in obj and "principal" in obj and "resourceId" in obj:
        return {"type": "kms_audit_jsonl"}
    mapping = {}
    for field, names in GENERIC_KEYS.items():
        k = next((n for n in names if n in obj), None)
        if k:
            mapping[field] = k
    return {"type": "generic_jsonl", "mapping": mapping, "keys": sorted(obj)[:30]}


# ------------------------------------------------------------------ draft
def draft_profile(target_id: str, *, base_url: str | None = None, openapi: dict[str, Any] | None = None, source: list[str] | None = None,
                  git: str | None = None, logs: list[str] | None = None, environment: str = "staging", ca_bundle: str | None = None) -> tuple[dict[str, Any], list[str]]:
    """Returns (profile dict, notes for the tester)."""
    prefix = re.sub(r"[^A-Z0-9]+", "_", target_id.upper()).strip("_")
    notes: list[str] = []
    prof: dict[str, Any] = {"id": target_id, "name": target_id, "description": "drafted by `t3 targets init` - review before use",
                            "kind": "service+source", "authorized": True, "environment": environment}
    host = urlparse(base_url).hostname if base_url else None
    prof["engagement"] = {"authorization_ref": "TODO: letter / ticket authorizing this test", "owner_contact": "TODO",
                          "scope_hosts": [host] if host else [], "window": {"start": "TODO", "end": "TODO"}, "test_accounts": ["TODO"]}
    required: set[str] = set()

    # source
    src_paths = [str(Path(os.path.expanduser(p)).resolve()) for p in (source or [])]
    if src_paths or git:
        sc = scan_source([Path(p) for p in src_paths]) if src_paths else {"languages": {}, "sbom": []}
        langs = list(sc["languages"]) or ["python"]
        prof["source"] = {"paths": src_paths, "languages": langs, "context_rules": DEFAULT_CONTEXT_RULES}
        if git:
            url, _, ref = git.partition("@") if not git.startswith("git@") else (git, "", "")
            prof["source"]["git"] = {"url": url, **({"ref": ref} if ref else {})}
            notes.append("source.git: cloned into workspace/<id>/src at scan time; languages and lockfiles are detected after the first clone")
        gaps = [l for l in sc["languages"] if l not in rule_packs() and sc["languages"][l] >= 3]
        if gaps:
            notes.append(f"no static rule pack for {', '.join(gaps)}: the gate will report CONDITIONAL until rules exist for them")
        if sc["sbom"]:
            prof["sbom"] = sc["sbom"]
        elif src_paths:
            notes.append("no lockfile found: add an SBOM (CycloneDX/SPDX from your build, or dpkg status of the image) under `sbom:`")
        required |= {"SR-01", "SR-04", "CR-01", "CR-06"}
    # service
    if base_url:
        u = urlparse(base_url)
        svc: dict[str, Any] = {"base_url": base_url.rstrip("/"), "verify_tls": True}
        if ca_bundle:
            svc["ca_bundle"] = ca_bundle
        if u.scheme == "https":
            svc["tls"] = {"host": u.hostname, "port": u.port or 443, "server_name": u.hostname, **({"ca_file": ca_bundle} if ca_bundle else {})}
        ops = operations(openapi) if openapi else []
        paths = {o["path"] for o in ops}
        hp = next((h for h in HEALTH_PATHS if h in paths), None)
        if hp:
            svc["health_path"] = hp
        login = next((o for o in ops if o["method"] == "POST" and LOGIN_PATHS.search(o["path"]) and any(PASS_FIELDS.match(k) for k in (o["request"] or o["form"]))), None)
        schemes = ((openapi or {}).get("components") or {}).get("securitySchemes") or {}
        cc = next((s for s in schemes.values() if s.get("type") == "oauth2" and "clientCredentials" in (s.get("flows") or {})), None)
        if login:
            tok = next((f for f in TOKEN_FIELDS if f in login["response"]), None)
            body = _body(login, prefix)
            svc["auth"] = {"login": {"method": "POST", "path": login["path"], **({"form": body} if login["form"] and not login["request"] else {"body": body}),
                                     **({"token": {"from": "json", "path": tok}} if tok else {}),
                                     "use_as": {"header": "Authorization", "format": "Bearer {token}"}}}
            if not tok:
                notes.append(f"login {login['path']}: no token field in the documented response; assuming a cookie session (auth.login.token: null)")
            notes.append(f"credentials: export {prefix}_USER and {prefix}_PASS in your terminal (a dedicated test account); never write them in the profile")
        elif cc:
            svc["auth"] = {"oauth2": {"token_url": cc["flows"]["clientCredentials"].get("tokenUrl", "TODO"), "client_id_env": f"{prefix}_CLIENT_ID",
                                      "client_secret_env": f"{prefix}_CLIENT_SECRET"}}
            notes.append(f"OAuth2 client credentials: export {prefix}_CLIENT_ID and {prefix}_CLIENT_SECRET")
        elif any(s.get("type") == "http" and s.get("scheme") == "bearer" for s in schemes.values()):
            svc["auth"] = {"token_env": f"{prefix}_TOKEN"}
            notes.append(f"bearer auth without a documented login: export {prefix}_TOKEN with a token of a test account")
        jwks = next((p for p in paths if "jwks" in p.lower() or p.endswith("/.well-known/openid-configuration")), None)
        protected = next((o for o in ops if o["method"] == "GET" and o["secured"] and not o["has_path_params"] and ME_PATHS.search(o["path"])), None) \
            or next((o for o in ops if o["method"] == "GET" and o["secured"] and not o["has_path_params"]), None)
        if protected and svc.get("auth"):
            svc["jwt"] = {"protected": {"method": "GET", "path": protected["path"], "auth": False}, "valid_if_status": [200],
                          "expired_token_env": f"{prefix}_EXPIRED_TOKEN", **({"jwks_url": jwks} if jwks else {})}
            notes.append(f"jwt: export {prefix}_EXPIRED_TOKEN with an old (expired) token of the test account to run DT-JWT-EXPIRED")
            required.add("SR-04")
        samplers = []
        for o in ops:
            if o["has_path_params"] or o["method"] not in ("GET", "POST"):
                continue
            for field in o["response"]:
                mt = classify_field(field, o["path"])
                if CIPHER_FIELDS.match(field) and not mt:
                    notes.append(f"{o['method']} {o['path']} returns '{field}': if it is a ciphertext, add a nonce sampler (extract nonce bytes with strip_prefix/decode/slice)")
                if not mt:
                    continue
                sid = re.sub(r"[^a-z0-9]+", "-", f"{o['path'].strip('/').split('/')[-1]}-{field}".lower()).strip("-")
                sp: dict[str, Any] = {"id": sid, "material_type": mt, "request": {"method": o["method"], "path": o["path"]},
                                      "extract": {"from": "json", "path": field}, "count": 200}
                body = _body(o, prefix)
                if body:
                    sp["request"]["body"] = body
                if o is login or not o["secured"]:
                    sp["request"]["auth"] = False
                if o is login:
                    sp["fresh_client"] = True
                    sp["count"] = 100
                samplers.append(sp)
                required |= {"SR-03", "CR-03"} if mt in ("nonce", "iv") else {"SR-01", "CR-04"}
        if samplers:
            svc["samplers"] = samplers
        if svc.get("auth", {}).get("login") and not any(s["material_type"] == "session" for s in samplers):
            notes.append("session cookies are not described by OpenAPI: `t3 targets check` reports the cookies login sets and suggests a session sampler")
        svc["lifecycle"] = {"restart": None}
        notes.append("service.lifecycle.restart: the command that restarts the service in staging (needed only for --level full --allow-state-change)")
        prof["service"] = svc
    # logs
    tel, log_files = [], []
    for lg in logs or []:
        path, _, typ = lg.partition(":") if re.match(r".+:(cloudtrail_json|auditd_raw|k8s_audit|vault_audit|generic_jsonl|kms_audit_jsonl|text)$", lg) else (lg, "", "")
        guess = {"type": typ} if typ else sniff_log(path)
        if guess.get("type") == "text":
            log_files.append(path)
        elif guess.get("type"):
            tel.append({"type": guess["type"], "path": path, **({"mapping": guess["mapping"]} if guess.get("mapping") else {})})
            if guess["type"] == "generic_jsonl":
                notes.append(f"{path}: generic JSONL, mapping guessed from keys {guess.get('keys')}: check it with `t3 telemetry show {target_id}`")
        else:
            notes.append(f"{path}: {guess.get('reason')}")
    if log_files:
        prof.setdefault("service", {"base_url": base_url or "TODO"})["log_files"] = log_files
        required.add("CR-06")
    if tel:
        prof["telemetry"] = tel
    if not base_url:
        prof["kind"] = "source" if prof.get("source") else "telemetry"
    elif not prof.get("source"):
        prof["kind"] = "service"
    prof["assurance"] = {"required": sorted(required)}
    return prof, notes


def to_yaml(prof: dict[str, Any], notes: list[str]) -> str:
    head = ["# Target profile drafted by `t3 targets init`. Review every TODO before the first scan.",
            "# Then: ./t3 targets check <id>   ./t3 scan -t <id> --plan   ./t3 scan -t <id> --level passive|active", "#"]
    head += [f"# - {n}" for n in notes]
    return "\n".join(head) + "\n" + yaml.safe_dump(prof, sort_keys=False, allow_unicode=True, width=160)


# ------------------------------------------------------------------ check
def check_profile(profile, *, send: bool = True) -> list[dict[str, Any]]:
    """[{check, status OK|WARN|FAIL|SKIP, detail}] - names and shapes only, never secret values."""
    from t3agent.targets.client import ProductClient, env_refs
    from t3agent.targets.extract import extract

    rows: list[dict[str, Any]] = []

    def add(check: str, status: str, detail: str) -> None:
        rows.append({"check": check, "status": status, "detail": detail})

    optional = {profile.service.jwt.expired_token_env} if profile.service and profile.service.jwt and profile.service.jwt.expired_token_env else set()
    names = env_refs(profile)
    missing = [n for n in names if not os.environ.get(n) and n not in optional]
    add("environment variables", "FAIL" if missing else "OK", ("missing: " + ", ".join(missing)) if missing else (", ".join(n for n in names if n not in optional) or "none needed"))
    if profile.source:
        from t3agent.tools.static.languages import language_gaps

        dirs = profile.source_dirs()
        absent = [str(d) for d in dirs if not d.exists()]
        if absent and not (profile.source.git and all(str(d).endswith("/src") for d in map(Path, absent))):
            add("source paths", "FAIL", "not found: " + ", ".join(absent))
        else:
            lg = language_gaps(profile)
            add("source paths", "WARN" if lg["gaps"] else "OK", f"{lg['detected']}" + (f"; no rule pack for {list(lg['gaps'])}" if lg["gaps"] else ""))
        if profile.source.git:
            import subprocess

            p = subprocess.run(["git", "ls-remote", "--exit-code", profile.source.git.url, profile.source.git.ref or "HEAD"], capture_output=True, text=True, timeout=60) if send else None
            add("git remote", "SKIP" if p is None else ("OK" if p.returncode == 0 else "FAIL"), profile.source.git.url + ("" if p is None or p.returncode == 0 else f": {p.stderr.strip()[:120]}"))
    if profile.sbom:
        from t3agent.tools.sbom import collect_sbom

        sb = collect_sbom(profile)
        add("SBOM", "WARN" if sb["notes"] else "OK", f"{sb['n_components']} components, {sb['n_crypto']} crypto" + (f"; {'; '.join(sb['notes'])[:160]}" if sb["notes"] else ""))
    for src in profile.telemetry:
        from collections import Counter
        from itertools import islice

        from t3agent.tools.telemetry.normalize import SUPPORTED, iter_source

        st: Counter = Counter()
        evs = list(islice(iter_source(src, profile, st), 200))
        status = "FAIL" if src.type not in SUPPORTED or not evs else ("WARN" if st["parse_errors"] or st["no_timestamp"] else "OK")
        add(f"telemetry {src.type}", status, f"{st['files']} file(s), first {len(evs)} events read, parse errors {st['parse_errors']}, no timestamp {st['no_timestamp']}"
            + ("" if src.type in SUPPORTED else " (format not normalized yet)"))
    svc = profile.service
    if not svc:
        return rows
    for f in svc.log_files:
        p = profile.resolve(f)
        add("log file", "OK" if p.exists() and os.access(p, os.R_OK) else "FAIL", f"{f}: " + ("readable" if p.exists() and os.access(p, os.R_OK) else "not readable"))
    if svc.log_command and send:
        import subprocess

        p = subprocess.run(svc.log_command, shell=True, capture_output=True, text=True, timeout=120, cwd=str(profile.resolve(".")))
        add("log command", "OK" if p.returncode == 0 else "FAIL", f"exit {p.returncode}, {len(p.stdout.splitlines())} lines")
    if not send:
        return rows
    if svc.tls:
        from t3agent.tools.tls import inspect_tls

        try:
            t = inspect_tls(svc.tls.host, svc.tls.port, svc.tls.server_name, str(profile.resolve(svc.tls.ca_file)) if svc.tls.ca_file else None)
            if not t.get("reachable"):
                add("TLS", "FAIL", f"{svc.tls.host}:{svc.tls.port} not reachable: {t.get('error')}")
            else:
                cert, chain = t["certificate"], t["chain"]
                ok = chain.get("trusted") and cert["name_matches"] and not cert["expired"]
                add("TLS", "OK" if ok else "WARN", f"{t['negotiated']['version']} · {cert['subject']} · trusted={chain.get('trusted')} · name ok={cert['name_matches']} · "
                    f"{cert['days_left']} days left" + (f" · {chain.get('reason')}" if not chain.get("trusted") else ""))
        except Exception as e:
            add("TLS", "FAIL", f"{type(e).__name__}: {e}"[:160])
    with ProductClient(profile, use_auth=False) as pc:
        try:
            h = pc.health()
            add("health", "OK" if h["ok"] else "FAIL", f"{h.get('path')} -> {h.get('status', h.get('error'))}")
        except Exception as e:
            add("health", "FAIL", f"{type(e).__name__}: {e}"[:160])
            return rows
    token = None
    if svc.auth and svc.auth.type != "none":
        with ProductClient(profile) as pc:
            try:
                auth = pc.auth
                auth.invalidate()
                token = auth.current_token()
                cookies = sorted(pc.client.cookies.keys()) if hasattr(pc, "client") else []
                shape = _token_shape(token)
                add("login / auth", "OK" if (token or cookies or svc.auth.type in ("headers", "basic")) else "FAIL",
                    f"type {svc.auth.type}; token: {shape}" + (f"; cookies set: {', '.join(cookies)}" if cookies else ""))
                if svc.auth.login and not any(s.material_type == "session" for s in svc.samplers):
                    r, _ = pc.call_op(svc.auth.login, {}, auth=False)
                    set_c = [c.split("=", 1)[0] for c in r.headers.get_list("set-cookie")]
                    if set_c:
                        add("suggestion", "WARN", f"login sets cookie(s) {', '.join(set_c)}: add a sampler "
                            f"{{id: session, material_type: session, request: <the login op with auth: false>, extract: {{from: cookie, name: {set_c[0]}}}, fresh_client: true}}")
            except Exception as e:
                add("login / auth", "FAIL", f"{type(e).__name__}: {e}"[:200])
    if svc.jwt and svc.jwt.protected is not None:
        from t3agent.targets.adapter import CryptoApiClient

        with CryptoApiClient(profile) as c:
            try:
                no = c.unauthenticated_status()
                yes = c.token_verify(token)["status"] if token else None
                good = yes in svc.jwt.valid_if_status and no not in svc.jwt.valid_if_status
                add("JWT oracle", "OK" if good else "FAIL", f"{svc.jwt.protected.path}: with token -> {yes}, without -> {no}"
                    + ("" if good else " (the oracle must accept the genuine token and refuse no token)"))
            except Exception as e:
                add("JWT oracle", "FAIL", f"{type(e).__name__}: {e}"[:200])
            if svc.jwt.jwks_url:
                from t3agent.targets.adapter import jwt_parts

                kid = (jwt_parts(token) or ({},))[0].get("kid") if token else None
                pem = c.public_key_pem(kid)
                add("JWKS", "OK" if pem else "FAIL", f"{svc.jwt.jwks_url}: " + ("public key for kid " + str(kid) if pem else "no usable key"))
            if svc.jwt.expired_token_env:
                add("expired token", "OK" if os.environ.get(svc.jwt.expired_token_env) else "WARN",
                    f"${svc.jwt.expired_token_env} " + ("set" if os.environ.get(svc.jwt.expired_token_env) else "not set: DT-JWT-EXPIRED will be skipped"))
    from t3agent.targets.client import std_params

    for sp in svc.samplers:
        vals = []
        try:
            for i in range(2):
                with ProductClient(profile, fresh=sp.fresh_client) as pc:
                    r, _ = pc.call_op(sp.request, std_params(i))
                ex = extract(r, sp.extract)
                vals.append((r.status_code, ex))
            got = [e for _, e in vals if e]
            if len(got) < 2:
                add(f"sampler {sp.id}", "FAIL", f"HTTP {[s for s, _ in vals]}: value not found at {sp.extract.source}:{sp.extract.path or sp.extract.name}")
                continue
            b = got[0]["bytes"]
            same = (got[0]["bytes"] or got[0]["text"]) == (got[1]["bytes"] or got[1]["text"])
            t0, t1 = got[0]["text"], got[1]["text"]
            pre = os.path.commonprefix([t0, t1])
            m = re.match(r"^([A-Za-z][A-Za-z0-9]*[_\-.:])", pre) if not sp.extract.strip_prefix else None
            hint = f"; values share the prefix '{m.group(1)}': set extract.strip_prefix so only the random part is analysed" if m and not same else ""
            add(f"sampler {sp.id}", "WARN" if same or hint else "OK", f"{sp.material_type}: {got[0]['encoding']}, " + (f"{len(b)} bytes" if b is not None else f"{len(t0)} chars")
                + ("; two requests returned the same value" if same else "") + hint)
        except Exception as e:
            add(f"sampler {sp.id}", "FAIL", f"{type(e).__name__}: {e}"[:200])
    return rows


def _token_shape(token: str | None) -> str:
    if not token:
        return "none"
    from t3agent.targets.adapter import jwt_parts

    parts = jwt_parts(token)
    if parts:
        h, c, _ = parts
        return f"JWT alg={h.get('alg')} kid={'yes' if h.get('kid') else 'no'} claims={sorted(c)[:8]} exp_in={int(c['exp']) - int(__import__('time').time()) if 'exp' in c else '?'}s"
    return f"opaque, {len(token)} chars"
