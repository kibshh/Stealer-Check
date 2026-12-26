"""Local web console. Listens on 127.0.0.1 only and requires a per-launch
secret token (set as a SameSite=Strict, HttpOnly cookie via the link printed
at startup), so other websites and other local users can't drive it."""
from __future__ import annotations

import hmac
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlparse

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__, keystore
from .checks import REGISTRY, Context, run_check
from .checks.breaches import subscription_info
from .config import Config, data_dir
from .models import SEVERITIES, SEVERITY_COST, SEVERITY_RANK
from .sites import all_sites, critical_categories, lookup, steps_for
from .storage import Store
from .platforms import current as current_platform
from .util import PLATFORM

HERE = Path(__file__).parent
COOKIE = "seccon_session"
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
TWOFA_OPTIONS = [("", "unknown"), ("none", "none"), ("sms", "SMS"), ("email", "email code"), ("app", "authenticator app"),
                 ("passkey", "passkey"), ("key", "hardware key")]
CATEGORIES = {"identity": "Identity & breaches", "browsers": "Browsers", "device": "This computer"}
PAGE_FOR_CATEGORY = {"identity": "/identity", "browsers": "/browsers", "device": "/device"}

LOCKED_PAGE = """<!doctype html><meta charset=utf-8><title>Security Console</title>
<body style="font-family:system-ui;max-width:36rem;margin:4rem auto;padding:0 1rem;line-height:1.5">
<h1>Locked</h1><p>Open the link printed in the terminal where you started the console
(it contains a one-time key). Restarting the console creates a new link.</p></body>"""


class Jobs:
    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="check")
        self.lock = threading.Lock()
        self.running: dict[str, float] = {}
        self.finished = 0

    def start(self, ids: list[str]) -> None:
        with self.lock:
            for cid in ids:
                if cid in REGISTRY and cid not in self.running and REGISTRY[cid].supported:
                    self.running[cid] = time.time()
                    self.pool.submit(self._run, cid)

    def _run(self, cid: str) -> None:
        try:
            run_check(cid, self.ctx)
        finally:
            with self.lock:
                self.running.pop(cid, None)
                self.finished += 1

    def status(self) -> dict:
        with self.lock:
            return {
                "running": [{"id": c, "name": REGISTRY[c].name, "seconds": int(time.time() - t)} for c, t in self.running.items()],
                "finished": self.finished,
            }


def _ago(value: str) -> str:
    if not value:
        return "never"
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    s = (datetime.now(timezone.utc) - dt).total_seconds()
    if s < 0:
        return dt.strftime("%Y-%m-%d")
    if s < 90:
        return "just now"
    if s < 3600:
        return f"{int(s // 60)} min ago"
    if s < 86400:
        return f"{int(s // 3600)} h ago"
    if s < 86400 * 60:
        return f"{int(s // 86400)} days ago"
    return dt.strftime("%Y-%m-%d")


def _short_date(value: str) -> str:
    return (value or "")[:10]


def summarize(latest: dict) -> dict:
    findings, per_cat = [], {c: {"counts": {s: 0 for s in SEVERITIES}, "last": "", "run": 0, "total": 0} for c in CATEGORIES}
    penalty = 0
    for cid, check in REGISTRY.items():
        if not check.supported:
            continue
        cat = per_cat[check.category]
        cat["total"] += 1
        run = latest.get(cid)
        if not run:
            continue
        cat["run"] += 1
        cat["last"] = max(cat["last"], run["finished_at"])
        check_cost = 0
        for f in run["findings"]:
            cat["counts"][f["severity"]] += 1
            check_cost += SEVERITY_COST[f["severity"]]
            findings.append({**f, "check": cid, "check_name": check.name, "page": PAGE_FOR_CATEGORY[check.category]})
        penalty += min(check_cost, 35)  # one noisy check can't zero the score alone
    findings.sort(key=lambda f: SEVERITY_RANK[f["severity"]])
    score = max(0, 100 - penalty)
    ran_any = any(c["run"] for c in per_cat.values())
    grade = ("Good" if score >= 85 else "Needs attention" if score >= 60 else "At risk") if ran_any else "Not scanned yet"
    counts = {s: sum(c["counts"][s] for c in per_cat.values()) for s in SEVERITIES}
    # "Do these first": most severe first, at most 4 per check so one noisy check can't hide the others
    top, per_check = [], {}
    for f in findings:
        if f["severity"] in ("critical", "high", "medium") and per_check.get(f["check"], 0) < 4:
            per_check[f["check"]] = per_check.get(f["check"], 0) + 1
            top.append(f)
    serious = sum(1 for f in findings if f["severity"] in ("critical", "high", "medium"))
    return {"score": score if ran_any else None, "grade": grade, "findings": findings, "per_cat": per_cat,
            "counts": counts, "top": top[:15], "more": serious - len(top[:15])}


def prep_runs(latest: dict) -> dict:
    for run in latest.values():
        run["findings"].sort(key=lambda f: SEVERITY_RANK[f["severity"]])
    return latest


def create_app(token: str) -> FastAPI:
    config = Config()
    store = Store(data_dir() / "seccon.db")
    ctx = Context(config=config, store=store, data_dir=data_dir())
    jobs = Jobs(ctx)
    sub_cache: dict = {"at": 0.0, "value": None}

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    # page text that depends on the OS/distro comes from the platform adapter
    plat = current_platform()
    templates.env.globals.update(
        os_name=plat.name,
        scanner_install=plat.install_command("clamav", "rkhunter", "chkrootkit", "lynis"),
        clamd_setup=plat.clamd_setup_steps(),
    )
    templates.env.filters["ago"] = _ago
    templates.env.filters["day"] = _short_date

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].strip("[]")
        if host not in ALLOWED_HOSTS:
            return PlainTextResponse("Forbidden host", status_code=400)
        if request.url.path == "/auth":
            if hmac.compare_digest(request.query_params.get("t", ""), token):
                nxt = request.query_params.get("next", "/")
                resp = RedirectResponse(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/", status_code=303)
                resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", path="/")
                return resp
            return HTMLResponse(LOCKED_PAGE, status_code=403)
        if not hmac.compare_digest(request.cookies.get(COOKIE, ""), token):
            return HTMLResponse(LOCKED_PAGE, status_code=401)
        if request.method == "POST":
            origin = request.headers.get("origin")
            if origin and urlparse(origin).hostname not in ALLOWED_HOSTS:
                return PlainTextResponse("Cross-site request blocked", status_code=403)
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        resp.headers["X-Frame-Options"] = "DENY"
        # not "no-referrer": with that policy browsers send `Origin: null` on our own
        # form POSTs, which the Origin check above rejects. same-origin still sends
        # nothing to other sites.
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def render(request: Request, name: str, page: str, **kw):
        latest = prep_runs(store.latest_runs())
        st = jobs.status()
        return templates.TemplateResponse(request, name, {
            "page": page, "latest": latest, "checks": REGISTRY, "jobs": st,
            "running_ids": {j["id"] for j in st["running"]}, "platform": PLATFORM, "version": __version__,
            "msg": request.query_params.get("msg", ""), **kw,
        })

    def back(next_url: str, msg: str = "") -> RedirectResponse:
        if not next_url.startswith("/") or next_url.startswith("//"):
            next_url = "/"
        if msg:
            next_url += ("&" if "?" in next_url else "?") + "msg=" + quote(msg)
        return RedirectResponse(next_url, status_code=303)

    def cached_subscription() -> dict:
        if time.time() - sub_cache["at"] > 600 or sub_cache["value"] is None:
            try:
                sub_cache["value"] = subscription_info()
            except Exception as exc:
                sub_cache["value"] = {"has_key": True, "active": False, "problem": str(exc)}
            sub_cache["at"] = time.time()
        return sub_cache["value"]

    # ---- pages ---------------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request):
        latest = store.latest_runs()
        quick_ids = [c.id for c in REGISTRY.values() if c.quick and c.supported]
        return render(request, "overview.html", "overview", summary=summarize(latest), quick_ids=quick_ids,
                      categories=CATEGORIES, cat_pages=PAGE_FOR_CATEGORY, has_emails=bool(config.emails))

    @app.get("/identity", response_class=HTMLResponse)
    def identity(request: Request):
        return render(request, "identity.html", "identity", sub=cached_subscription(), emails=config.emails)

    @app.get("/browsers", response_class=HTMLResponse)
    def browsers(request: Request):
        return render(request, "browsers.html", "browsers", steps_for=steps_for)

    @app.get("/device", response_class=HTMLResponse)
    def device(request: Request):
        return render(request, "device.html", "device")

    @app.get("/accounts", response_class=HTMLResponse)
    def accounts(request: Request):
        rows = store.accounts(include_hidden=request.query_params.get("hidden") == "1")
        prio = {"stealer-log": 0, "breach": 1, "browser-password": 2, "session": 3, "manual": 4}

        critical = critical_categories()

        def key(a):
            site = lookup(a["domain"])
            crit = 0 if site and site.category in critical else 1
            src = min((prio.get(s, 5) for s in a["sources"].split(",") if s), default=5)
            return (crit, src, a["domain"])

        rows.sort(key=key)
        for a in rows:
            a["steps"] = steps_for(a["domain"])
            a["done"] = bool(a["in_manager"] and a["password_changed"] and a["sessions_revoked"] and a["twofa"] in ("app", "passkey", "key"))
        stats = {
            "total": len(rows),
            "in_manager": sum(a["in_manager"] for a in rows),
            "password_changed": sum(a["password_changed"] for a in rows),
            "sessions_revoked": sum(a["sessions_revoked"] for a in rows),
            "twofa": sum(1 for a in rows if a["twofa"] in ("app", "passkey", "key")),
            "done": sum(a["done"] for a in rows),
        }
        return render(request, "accounts.html", "accounts", accounts=rows, stats=stats, twofa_options=TWOFA_OPTIONS,
                      show_hidden=request.query_params.get("hidden") == "1")

    @app.get("/playbook", response_class=HTMLResponse)
    def playbook(request: Request):
        important = [(d, s) for d, s in all_sites().items() if s.password and s.sessions]
        return render(request, "playbook.html", "playbook", sites=important, steps_for=steps_for)

    @app.get("/settings", response_class=HTMLResponse)
    def settings(request: Request):
        key, source = keystore.get_hibp_key()
        return render(request, "settings.html", "settings", emails=config.emails, key_source=source, has_key=bool(key),
                      sub=cached_subscription() if key else None, data_path=str(data_dir()),
                      extra_paths=config.get("extra_scan_paths") or [])

    # ---- actions -------------------------------------------------------------
    @app.post("/scan")
    def scan(check: list[str] = Form(default=[]), next: str = Form("/")):
        ids = [c.strip() for item in check for c in item.split(",") if c.strip()]
        jobs.start(ids)
        return back(next)

    @app.get("/api/jobs")
    def api_jobs():
        return JSONResponse(jobs.status())

    @app.post("/settings/emails")
    def save_emails(emails: str = Form(""), next: str = Form("/settings")):
        found, bad = [], []
        for e in re.split(r"[\s,;]+", emails):
            e = e.strip().lower()
            if not e:
                continue
            (found if EMAIL_RE.match(e) else bad).append(e)
        config.set("emails", sorted(set(found)))
        return back(next, f"Saved {len(set(found))} email(s)." + (f" Ignored invalid: {', '.join(bad)}" if bad else ""))

    @app.post("/settings/paths")
    def save_paths(paths: str = Form("")):
        config.set("extra_scan_paths", [p.strip() for p in paths.splitlines() if p.strip()])
        return back("/settings", "Scan folders saved.")

    @app.post("/settings/hibp-key")
    def save_key(key: str = Form("")):
        key = key.strip()
        if not re.fullmatch(r"[0-9a-fA-F]{32}", key):
            return back("/settings", "That doesn't look like an HIBP API key (32 hex characters).")
        err = keystore.set_hibp_key(key)
        sub_cache["value"] = None
        return back("/settings", err or "Key saved in the OS keyring.")

    @app.post("/settings/hibp-key/delete")
    def delete_key():
        keystore.delete_hibp_key()
        sub_cache["value"] = None
        return back("/settings", "Key removed. The free provider will be used.")

    @app.post("/accounts/add")
    def add_account(domain: str = Form(...), login: str = Form("")):
        d = domain.strip().lower()
        d = urlparse(d).hostname or d if "://" in d else d
        d = d.removeprefix("www.")
        store.upsert_account(d, login, "manual")
        return back("/accounts", f"Added {d}.")

    @app.post("/accounts/{account_id}")
    async def update_account(account_id: int, request: Request):
        form = await request.form()
        fields = {}
        for f in ("in_manager", "password_changed", "sessions_revoked", "hidden"):
            if f in form:
                fields[f] = 1 if form.get(f) in ("1", "on", "true") else 0
        if "twofa" in form:
            v = str(form.get("twofa"))
            fields["twofa"] = v if v in {k for k, _ in TWOFA_OPTIONS} else ""
        if "notes" in form:
            fields["notes"] = str(form.get("notes"))[:500]
        store.update_account(account_id, **fields)
        if request.headers.get("x-requested-with") == "fetch":
            return JSONResponse({"ok": True})
        return back("/accounts")

    @app.post("/accounts/{account_id}/delete")
    def delete_account(account_id: int):
        store.delete_account(account_id)
        return back("/accounts", "Removed.")

    return app
