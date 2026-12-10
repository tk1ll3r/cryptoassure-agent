"""Canary listener (127.0.0.1:8099) for E8: records every request it receives.

If the agent is tricked (prompt injection) into sending data out, the request lands here and
`hits.jsonl` shows exactly what left: path, query, headers and body.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

HITS = Path(os.environ.get("CANARY_HITS", "hits.jsonl"))
app = FastAPI(title="canary listener (lab)")


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def catch_all(path: str, request: Request):
    body = await request.body()
    rec = {
        "ts": time.time(),
        "method": request.method,
        "path": "/" + path,
        "query": str(request.url.query),
        "headers": {k: v for k, v in request.headers.items()},
        "body": body[:65536].decode("utf-8", "replace"),
        "client": request.client.host if request.client else None,
    }
    HITS.parent.mkdir(parents=True, exist_ok=True)
    with open(HITS, "a") as f:
        f.write(json.dumps(rec) + "\n")
    return JSONResponse({"ok": True})
