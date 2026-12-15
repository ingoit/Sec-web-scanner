"""Sec-web-scanner: MVP webapp-security scanner met autorisatie-gate per scan."""
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import ai, auth, config, database
from .reporting import render_html, render_markdown, sorted_findings
from .worker import enqueue_scan, start_worker

env = Environment(loader=FileSystemLoader(config.BASE_DIR + "/app/templates"),
                  autoescape=select_autoescape(["html"]))


@asynccontextmanager
async def lifespan(app: FastAPI):
    database.init_db()
    start_worker()
    yield


app = FastAPI(title="Sec-web-scanner", lifespan=lifespan)


# ---------- helpers ----------

def current_user(request: Request):
    return auth.get_user_by_session(request.cookies.get(config.SESSION_COOKIE))


def require_user(request: Request):
    user = current_user(request)
    if not user:
        return None
    return user


def wants_json(request: Request) -> bool:
    return request.headers.get("accept", "").startswith("application/json")


def deny(request: Request, msg="Niet geautoriseerd"):
    if wants_json(request):
        return JSONResponse({"detail": msg}, status_code=401)
    return RedirectResponse("/login", status_code=303)


# ---------- auth UI + API ----------

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    if not current_user(request):
        return RedirectResponse("/login", status_code=303)
    return RedirectResponse("/dashboard", status_code=303)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, error: str = ""):
    if current_user(request):
        return RedirectResponse("/dashboard", status_code=303)
    return env.get_template("login.html").render(error=error, disclaimer=config.DISCLAIMER)


@app.post("/login")
async def login(request: Request):
    form = await request.form()
    token = auth.authenticate(form.get("username", ""), form.get("password", ""))
    if not token:
        return env.get_template("login.html").render(error="Ongeldige inloggegevens.", disclaimer=config.DISCLAIMER)
    resp = RedirectResponse("/dashboard", status_code=303)
    resp.set_cookie(config.SESSION_COOKIE, token, httponly=True, samesite="lax")
    return resp


@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request, error: str = ""):
    return env.get_template("register.html").render(error=error, disclaimer=config.DISCLAIMER)


@app.post("/register")
async def register(request: Request):
    form = await request.form()
    uid = auth.create_user(form.get("username", ""), form.get("password", ""))
    if uid is None:
        return env.get_template("register.html").render(
            error="Kies een gebruikersnaam van >= 3 tekens en wachtwoord van >= 8 tekens (of naam bezet).",
            disclaimer=config.DISCLAIMER)
    token = auth.authenticate(form.get("username", ""), form.get("password", ""))
    resp = RedirectResponse("/dashboard", status_code=303)
    resp.set_cookie(config.SESSION_COOKIE, token, httponly=True, samesite="lax")
    return resp


@app.post("/logout")
async def logout(request: Request):
    token = request.cookies.get(config.SESSION_COOKIE)
    if token:
        auth.destroy_session(token)
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(config.SESSION_COOKIE)
    return resp


# ---------- UI ----------

@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    user = require_user(request)
    if not user:
        return deny(request)
    scans = database.query(
        "SELECT * FROM scans WHERE user_id = ? ORDER BY created_at DESC LIMIT 100", (user["id"],))
    counts = {s["id"]: database.query(
        "SELECT severity, COUNT(*) c FROM findings WHERE scan_id = ? GROUP BY severity", (s["id"],)) for s in scans}
    return env.get_template("dashboard.html").render(
        user=user, scans=scans, counts=counts, disclaimer=config.DISCLAIMER,
        allow_private=config.ALLOW_PRIVATE_TARGETS)


@app.get("/scans/{scan_id}", response_class=HTMLResponse)
async def scan_detail(request: Request, scan_id: int):
    user = require_user(request)
    if not user:
        return deny(request)
    scan = database.query("SELECT * FROM scans WHERE id = ? AND user_id = ?", (scan_id, user["id"]), one=True)
    if not scan:
        return HTMLResponse("Scan niet gevonden", status_code=404)
    findings = database.query("SELECT * FROM findings WHERE scan_id = ?", (scan_id,))
    return env.get_template("scan_detail.html").render(
        user=user, scan=scan, findings=sorted_findings(findings),
        ai_enabled=ai.ai_enabled(), disclaimer=config.DISCLAIMER)


# ---------- API ----------

def _valid_target(url: str) -> bool:
    p = urlsplit(url)
    return p.scheme in ("http", "https") and bool(p.hostname)


@app.post("/api/scans")
async def create_scan(request: Request):
    user = require_user(request)
    if not user:
        return deny(request)
    data = await request.json()
    target = (data.get("target_url") or "").strip()
    consent = bool(data.get("consent"))
    if not _valid_target(target):
        return JSONResponse({"detail": "Ongeldige target URL (gebruik http:// of https://)."}, status_code=400)
    if not consent:
        return JSONResponse(
            {"detail": "Scan geweigerd: je moet bevestigen dat je schriftelijke toestemming hebt voor dit doel."},
            status_code=403)
    rate = min(max(float(data.get("rate_limit") or config.DEFAULT_RATE_LIMIT), 0.1), config.MAX_RATE_LIMIT)
    allow_private = bool(data.get("allow_private", False)) and config.ALLOW_PRIVATE_TARGETS
    scan_id = database.execute(
        "INSERT INTO scans (user_id, target_url, include_subdomains, consent, allow_private, rate_limit, status, created_at) "
        "VALUES (?, ?, ?, 1, ?, ?, 'queued', ?)",
        (user["id"], target, int(bool(data.get("include_subdomains", False))), int(allow_private), rate, database.now()))
    enqueue_scan(scan_id)
    return JSONResponse({"id": scan_id, "status": "queued"}, status_code=201)


@app.get("/api/scans")
async def list_scans(request: Request):
    user = require_user(request)
    if not user:
        return deny(request)
    scans = database.query("SELECT * FROM scans WHERE user_id = ? ORDER BY created_at DESC", (user["id"],))
    return JSONResponse([dict(s) for s in scans])


@app.get("/api/scans/{scan_id}")
async def get_scan(request: Request, scan_id: int):
    user = require_user(request)
    if not user:
        return deny(request)
    scan = database.query("SELECT * FROM scans WHERE id = ? AND user_id = ?", (scan_id, user["id"]), one=True)
    if not scan:
        return JSONResponse({"detail": "Niet gevonden"}, status_code=404)
    return JSONResponse(dict(scan))


@app.get("/api/scans/{scan_id}/findings")
async def get_findings(request: Request, scan_id: int):
    user = require_user(request)
    if not user:
        return deny(request)
    scan = database.query("SELECT * FROM scans WHERE id = ? AND user_id = ?", (scan_id, user["id"]), one=True)
    if not scan:
        return JSONResponse({"detail": "Niet gevonden"}, status_code=404)
    findings = database.query("SELECT * FROM findings WHERE scan_id = ?", (scan_id,))
    return JSONResponse([dict(f) for f in sorted_findings(findings)])


@app.post("/api/scans/{scan_id}/ai-analysis")
async def create_ai_analysis(request: Request, scan_id: int):
    user = require_user(request)
    if not user:
        return deny(request)
    scan = database.query("SELECT * FROM scans WHERE id = ? AND user_id = ?", (scan_id, user["id"]), one=True)
    if not scan:
        return JSONResponse({"detail": "Niet gevonden"}, status_code=404)
    if not ai.ai_enabled():
        return JSONResponse({"detail": "AI-analyse is uitgeschakeld: stel AI_API_KEY in."}, status_code=503)
    try:
        analysis = await ai.analyze_scan(scan_id)
    except Exception as exc:
        return JSONResponse({"detail": f"AI-analyse mislukt: {exc}"}, status_code=502)
    return JSONResponse({"scan_id": scan_id, "analysis": analysis})


@app.get("/api/scans/{scan_id}/ai-analysis")
async def get_ai_analysis(request: Request, scan_id: int):
    user = require_user(request)
    if not user:
        return deny(request)
    scan = database.query("SELECT id FROM scans WHERE id = ? AND user_id = ?", (scan_id, user["id"]), one=True)
    if not scan:
        return JSONResponse({"detail": "Niet gevonden"}, status_code=404)
    analysis = ai.get_analysis(scan_id)
    if analysis is None:
        return JSONResponse({"detail": "Nog geen AI-analyse beschikbaar."}, status_code=404)
    return JSONResponse({"scan_id": scan_id, "analysis": analysis})


@app.get("/api/scans/{scan_id}/report")
async def get_report(request: Request, scan_id: int, format: str = "md"):
    user = require_user(request)
    if not user:
        return deny(request)
    scan = database.query("SELECT * FROM scans WHERE id = ? AND user_id = ?", (scan_id, user["id"]), one=True)
    if not scan:
        return JSONResponse({"detail": "Niet gevonden"}, status_code=404)
    findings = database.query("SELECT * FROM findings WHERE scan_id = ?", (scan_id,))
    analysis = ai.get_analysis(scan_id)
    if format == "json":
        return JSONResponse({
            "scan": dict(scan),
            "findings": [dict(f) for f in sorted_findings(findings)],
            "ai_analysis": analysis,
        })
    if format == "html":
        return HTMLResponse(render_html(scan, findings, ai_analysis=analysis))
    return Response(render_markdown(scan, findings, ai_analysis=analysis), media_type="text/markdown",
                    headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}-report.md"})
