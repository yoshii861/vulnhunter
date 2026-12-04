"""VulnHunter — FastAPI application entrypoint.

Run:  python -m uvicorn app:app --host 0.0.0.0 --port 8000
(or use ../start.sh)

Endpoints (22):
  Auth:      POST /api/login, GET /api/me, POST /api/users, GET /api/users
  Scans:     POST /api/scans, GET /api/scans, GET /api/scans/{id},
             GET /api/scans/{id}/findings, DELETE /api/scans/{id}
  Diff:      GET /api/scans/{id}/diff
  Reports:   GET /api/scans/{id}/report.html, GET /api/scans/{id}/report.pdf
  Templates: GET /api/templates, POST /api/templates
  Vault:     GET /api/vault, POST /api/vault
  Catalogue: GET /api/plugins, GET /api/intensities
  Health:    GET /api/health, GET /api/tools
  Live feed: WS  /ws
  UI:        GET / (serves frontend)
"""
import asyncio
import time
import os
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Depends, Header
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import config
from core import db, auth, vault, engine, reporting
from core.events import hub

app = FastAPI(title="VulnHunter", version="2.0")

FRONTEND = Path(__file__).resolve().parent.parent / "frontend"


# ── startup ──────────────────────────────────────────────────────────────────
@app.on_event("startup")
def _startup():
    db.init_db()
    auth.ensure_admin()


# ── auth dependency ──────────────────────────────────────────────────────────
def current_user(authorization: str = Header(default="")):
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing bearer token")
    claims = auth.decode_token(authorization[7:])
    if not claims:
        raise HTTPException(401, "Invalid or expired token")
    return claims


def require_admin(user=Depends(current_user)):
    if user.get("role") != "admin":
        raise HTTPException(403, "Admin only")
    return user


# ── models ───────────────────────────────────────────────────────────────────
class LoginIn(BaseModel):
    username: str
    password: str


class ScanIn(BaseModel):
    target: str
    intensity: str = "normal"
    plugins: list[str] | None = None
    diff: bool = True


class UserIn(BaseModel):
    username: str
    password: str
    role: str = "analyst"


class TemplateIn(BaseModel):
    name: str
    intensity: str
    plugins: list[str]


class VaultIn(BaseModel):
    label: str
    username: str
    password: str


# ── auth routes ──────────────────────────────────────────────────────────────
@app.post("/api/login")
def login(body: LoginIn):
    user = auth.authenticate(body.username, body.password)
    if not user:
        raise HTTPException(401, "Invalid credentials")
    return {"token": auth.issue_token(user), "user": user}


@app.get("/api/me")
def me(user=Depends(current_user)):
    return user


@app.post("/api/users")
def create_user(body: UserIn, _=Depends(require_admin)):
    with db.connect() as c:
        exists = c.execute("SELECT id FROM users WHERE username=?", (body.username,)).fetchone()
        if exists:
            raise HTTPException(409, "User exists")
        c.execute("INSERT INTO users (username, pw_hash, role, created) VALUES (?,?,?,?)",
                  (body.username, auth.hash_password(body.password), body.role, time.time()))
    return {"ok": True}


@app.get("/api/users")
def list_users(_=Depends(require_admin)):
    with db.connect() as c:
        rows = c.execute("SELECT username, role, created FROM users ORDER BY username").fetchall()
        return [dict(r) for r in rows]


# ── catalogue ────────────────────────────────────────────────────────────────
@app.get("/api/plugins")
def plugins():
    return engine.plugin_catalogue()


@app.get("/api/intensities")
def intensities():
    return list(config.INTENSITY.keys())


@app.get("/api/health")
def health():
    return {"status": "ok", "time": time.time()}


@app.get("/api/tools")
def tools():
    import shutil
    return {name: bool(shutil.which(binary)) for name, binary in config.TOOLS.items()}


# ── scans ────────────────────────────────────────────────────────────────────
@app.post("/api/scans")
async def start_scan(body: ScanIn, user=Depends(current_user)):
    selected = body.plugins or engine.PLUGIN_ORDER
    scan_id = db.create_scan(body.target, body.intensity, user["sub"])
    # Launch the scan in the background; the WebSocket feed streams progress.
    asyncio.create_task(
        engine.run_scan(scan_id, body.target, body.intensity, selected, body.diff))
    return {"scan_id": scan_id, "status": "running"}


@app.get("/api/scans")
def scans(user=Depends(current_user)):
    return db.list_scans()


@app.get("/api/scans/{scan_id}")
def scan_detail(scan_id: int, user=Depends(current_user)):
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "No such scan")
    return s


@app.get("/api/scans/{scan_id}/findings")
def scan_findings(scan_id: int, user=Depends(current_user)):
    return db.get_findings(scan_id)


@app.get("/api/scans/{scan_id}/diff")
def scan_diff(scan_id: int, user=Depends(current_user)):
    findings = db.get_findings(scan_id)
    out = {"new": [], "persistent": [], "resolved": []}
    for f in findings:
        out["new" if not f.get("fingerprint") else "persistent"].append(f["title"])
    return out


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: int, _=Depends(require_admin)):
    with db.connect() as c:
        c.execute("DELETE FROM findings WHERE scan_id=?", (scan_id,))
        c.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    return {"ok": True}


# ── reports ──────────────────────────────────────────────────────────────────
@app.get("/api/scans/{scan_id}/report.html", response_class=HTMLResponse)
def report_html(scan_id: int, user=Depends(current_user)):
    import json
    s = db.get_scan(scan_id)
    if not s or not s.get("results_json"):
        raise HTTPException(404, "No completed scan")
    results = json.loads(s["results_json"])
    path = reporting.write_html(scan_id, s, results)
    return HTMLResponse(path.read_text(encoding="utf-8"))


@app.get("/api/scans/{scan_id}/report.pdf")
def report_pdf(scan_id: int, user=Depends(current_user)):
    import json
    s = db.get_scan(scan_id)
    if not s or not s.get("results_json"):
        raise HTTPException(404, "No completed scan")
    results = json.loads(s["results_json"])
    html_path = reporting.write_html(scan_id, s, results)
    pdf = reporting.write_pdf(scan_id, html_path)
    if not pdf:
        raise HTTPException(501, "wkhtmltopdf not installed — use report.html")
    return FileResponse(pdf, filename=f"vulnhunter-scan-{scan_id}.pdf")


# ── templates ────────────────────────────────────────────────────────────────
@app.get("/api/templates")
def templates(user=Depends(current_user)):
    return db.list_templates()


@app.post("/api/templates")
def save_template(body: TemplateIn, user=Depends(current_user)):
    db.save_template(body.name, body.intensity, body.plugins)
    return {"ok": True}


# ── vault ────────────────────────────────────────────────────────────────────
@app.get("/api/vault")
def vault_list(user=Depends(current_user)):
    return vault.labels()


@app.post("/api/vault")
def vault_store(body: VaultIn, user=Depends(current_user)):
    vault.store(body.label, {"username": body.username, "password": body.password})
    return {"ok": True}


# ── websocket live feed ──────────────────────────────────────────────────────
@app.websocket("/ws")
async def ws(websocket: WebSocket):
    await hub.connect(websocket)
    try:
        while True:
            await websocket.receive_text()  # keepalive; client sends pings
    except WebSocketDisconnect:
        await hub.disconnect(websocket)
    except Exception:
        await hub.disconnect(websocket)


# ── frontend ─────────────────────────────────────────────────────────────────
@app.get("/", response_class=HTMLResponse)
def index():
    idx = FRONTEND / "index.html"
    if idx.exists():
        return HTMLResponse(idx.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>VulnHunter</h1><p>Frontend missing.</p>")


if FRONTEND.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND)), name="static")
