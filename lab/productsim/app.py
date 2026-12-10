"""productsim: a small product-like web service (login, sessions, JWT, password reset, API keys,
encrypted notes) used to validate t3agent's real-product path: auth from environment variables,
samplers, the JWT status-code oracle, JWKS, shell lifecycle, TLS verification.

PS_MODE=secure|flawed selects secure_impl / flawed_impl. Lab fixture: the default test account
is for this fixture only.
"""
from __future__ import annotations

import base64
import importlib
import os

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

import common as C

impl = importlib.import_module("flawed_impl" if C.MODE == "flawed" else "secure_impl")

app = FastAPI(title="productsim", version="1.4.2", description="Notes service (staging)")
bearer = HTTPBearer(auto_error=False)
NOTES = impl.NotesCipher(C.NOTES_KEY)
_notes: dict[int, bytes] = {}
_users: dict[str, tuple[bytes, bytes]] = {}
for entry in os.environ.get("PS_USERS", "tester:t3-lab-password").split(","):
    u, _, pw = entry.partition(":")
    _users[u] = impl.hash_password(pw)
_sessions: dict[str, str] = {}


class LoginIn(BaseModel):
    username: str
    password: str


class LoginOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    csrf_token: str


class MeOut(BaseModel):
    sub: str
    scope: str | None = None


class ResetIn(BaseModel):
    username: str


class ResetOut(BaseModel):
    status: str
    debug_token: str | None = None


class ApiKeyOut(BaseModel):
    api_key: str


class NoteIn(BaseModel):
    text: str


class NoteOut(BaseModel):
    id: int
    data: str


class NoteText(BaseModel):
    text: str


def _ip(req: Request) -> str | None:
    return req.client.host if req.client else None


def current_user(req: Request, cred: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
    if cred is None:
        raise HTTPException(401, "missing bearer token")
    try:
        claims = impl.verify_access_token(cred.credentials, C.PUBLIC_KEY, C.AUDIENCE, C.ISSUER)
    except Exception:
        C.audit("token_rejected", None, "denied", key_id=C.KID, ip=_ip(req), ua=req.headers.get("user-agent"))
        raise HTTPException(401, "invalid token")
    if not claims.get("sub"):
        raise HTTPException(401, "invalid token")
    return claims


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


@app.post("/api/login", response_model=LoginOut)
def login(body: LoginIn, req: Request, resp: Response) -> LoginOut:
    rec = _users.get(body.username)
    if not rec or not impl.check_password(body.password, rec[0], rec[1]):
        C.audit("login", body.username, "denied", ip=_ip(req), ua=req.headers.get("user-agent"))
        raise HTTPException(401, "bad credentials")
    sid = impl.new_session_id()
    _sessions[sid] = body.username
    resp.set_cookie("ps_session", sid, httponly=True, secure=True, samesite="lax")
    C.audit("login", body.username, "ok", key_id=C.KID, ip=_ip(req), ua=req.headers.get("user-agent"))
    return LoginOut(access_token=C.issue_access_token(body.username), expires_in=C.TOKEN_TTL, csrf_token=impl.new_csrf_token(sid))


@app.get("/api/me", response_model=MeOut)
def me(user: dict = Depends(current_user)) -> MeOut:
    return MeOut(sub=user["sub"], scope=user.get("scope"))


@app.post("/api/password-reset", response_model=ResetOut)
def password_reset(body: ResetIn, req: Request) -> ResetOut:
    token = impl.new_reset_token()
    C.log.info(impl.reset_log_line(body.username, token))
    C.audit("password_reset_requested", body.username, "ok", ip=_ip(req), ua=req.headers.get("user-agent"))
    return ResetOut(status="sent", debug_token=token if C.DEBUG_TOKENS else None)


@app.post("/api/keys", response_model=ApiKeyOut)
def create_api_key(req: Request, user: dict = Depends(current_user)) -> ApiKeyOut:
    key = impl.new_api_key()
    C.audit("api_key_created", user["sub"], "ok", ip=_ip(req), ua=req.headers.get("user-agent"))
    return ApiKeyOut(api_key=key)


@app.post("/api/notes", response_model=NoteOut)
def create_note(body: NoteIn, req: Request, user: dict = Depends(current_user)) -> NoteOut:
    blob = NOTES.seal(body.text.encode(), user["sub"].encode())
    nid = len(_notes) + 1
    _notes[nid] = blob
    C.audit("note_encrypted", user["sub"], "ok", key_id=C.NOTES_KEY_ID, ip=_ip(req), ua=req.headers.get("user-agent"))
    return NoteOut(id=nid, data="enc:v1:" + base64.urlsafe_b64encode(blob).rstrip(b"=").decode())


@app.get("/api/notes/{nid}", response_model=NoteText)
def read_note(nid: int, req: Request, user: dict = Depends(current_user)) -> NoteText:
    blob = _notes.get(nid)
    if blob is None:
        raise HTTPException(404, "no such note")
    try:
        text = NOTES.open(blob, user["sub"].encode()).decode()
    except Exception:
        C.audit("note_decrypted", user["sub"], "denied", key_id=C.NOTES_KEY_ID, ip=_ip(req))
        raise HTTPException(403, "not your note")
    C.audit("note_decrypted", user["sub"], "ok", key_id=C.NOTES_KEY_ID, ip=_ip(req))
    return NoteText(text=text)


@app.get("/.well-known/jwks.json")
def jwks() -> dict:
    return C.jwks()
