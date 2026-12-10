"""Triage dashboard: browse advisories, rules and findings; confirm / dismiss findings; export.

Server-rendered with Jinja2 (autoescape on), plain HTML forms that a small script enhances.
Sign-in is required once a dashboard account exists (see auth.py); each account has a role
(viewer / triager / admin) checked on every change. Without accounts it serves 127.0.0.1 only
(see `aftershock serve`). Defences: Host allow-list (DNS rebinding), same-origin check on POST
(CSRF), no framing (clickjacking), small form bodies only.
"""

from __future__ import annotations

import logging

import json
import re
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlencode, urlsplit

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from aftershock.auth import (
    COOKIE,
    COOKIE_HTTPS,
    MAX_PASSWORD,
    SESSION_IDLE_MINUTES,
    SESSION_MAX_HOURS,
    LOGIN_SLOTS,
    LoginThrottle,
    has_role,
    hash_password,
    needs_rehash,
    new_session_token,
    token_hash,
    verify_password,
)
from aftershock.config import get_settings
from aftershock.db import Store
from aftershock.export import build_rule_pack, findings_to_sarif, osv_link
from aftershock.models import Advisory, Finding

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
STATIC_DIR = Path(__file__).resolve().parent / "static"
PAGE_SIZE = 50
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3}
RULE_STATUSES = ("validated", "review", "rejected", "draft", "superseded")  # Rule.state values
FINDING_STATUSES = ("new", "confirmed", "dismissed")
STATUS_LABELS = {"confirmed": "Confirm", "dismissed": "Dismiss", "new": "Reopen"}
MAX_FORM_BYTES = 4096  # the triage forms post two short fields
log = logging.getLogger("aftershock")

SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                               "frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class FormTooLarge(Exception):
    pass


async def _read_form(request: Request) -> dict[str, list[str]]:
    """Parse a small urlencoded form; refuse anything bigger than MAX_FORM_BYTES."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_FORM_BYTES:
        raise FormTooLarge
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_FORM_BYTES:
            raise FormTooLarge
    return parse_qs(body.decode("utf-8", "replace"))


def _safe_next(value: str | None, default: str = "/findings") -> str:
    """Only allow redirects to local paths (no scheme, no protocol-relative URLs)."""
    if not value or not value.startswith("/") or value.startswith("//") or "\\" in value:
        return default
    return value


def _advisory_map(store: Store) -> dict[str, Advisory]:
    return {a.id: a for a in store.list_advisories()}


def severity_label(value: str) -> str:
    v = (value or "").strip().upper()
    return {"MODERATE": "medium"}.get(v, v.lower()) if v in SEVERITY_ORDER else "unknown"


def _parse_time(value: str) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace(" ", "T"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def time_ago(value: str) -> str:
    """'3 min ago' style for UTC timestamps from SQLite / OSV; '' when unknown."""
    dt = _parse_time(value)
    if dt is None:
        return ""
    secs = max(0, int((datetime.now(UTC) - dt).total_seconds()))
    for size, unit in ((86400 * 365, "y"), (86400 * 30, "mo"), (86400, "d"), (3600, "h"), (60, "min")):
        if secs >= size:
            return f"{secs // size} {unit} ago"
    return "just now"


def _watch_state(store: Store) -> dict:
    """Watcher cursor per ecosystem and today's Claude spend, for the overview page."""
    settings = get_settings()
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    cursors = {k.split(":", 1)[1]: v for k, v in store.kv_items("watch:").items()}
    spent = float(store.get_kv(f"spend:usd:{today}") or 0)
    return {"cursors": cursors, "spent": spent, "budget": settings.max_daily_cost,
            "notify": bool(settings.notify_webhook)}


def _code_lines(f: Finding) -> list[dict]:
    """Lines to show for a finding: stored context when we have it, else the matched snippet."""
    try:
        ctx = json.loads(f.context) if f.context else None
    except ValueError:
        ctx = None
    if ctx and isinstance(ctx.get("lines"), list) and isinstance(ctx.get("start"), int):
        start, lines = ctx["start"], [str(x) for x in ctx["lines"]]
    else:
        start, lines = f.start_line, f.snippet.splitlines() or [""]
    end = max(f.end_line, f.start_line)
    return [{"no": start + i, "text": text, "hit": f.start_line <= start + i <= end}
            for i, text in enumerate(lines)]


_EXPLAIN_KEYS = re.compile(r"(?:^|[;:]\s*)(source|sink|fix)\s*=\s*", re.I)


def explain_parts(text: str) -> dict:
    """Split Claude's 'summary: source=...; sink=...; fix=...' explanation into labelled parts.
    Text without those keys comes back as {'summary': text}."""
    text = (text or "").strip()
    if not text or text == "hand-written":
        return {}
    pieces = _EXPLAIN_KEYS.split(text)
    out = {"summary": pieces[0].strip().rstrip(":;").strip()}
    for key, value in zip(pieces[1::2], pieces[2::2]):
        out[key.lower()] = value.strip().rstrip(";").strip()
    return out


def advisory_runs(findings: list[Finding]) -> list[tuple[str, list[Finding]]]:
    """Consecutive findings of one advisory, as (advisory id, findings). The order is kept, so a
    list sorted by severity groups by advisory, and any other order still reads top to bottom."""
    runs: list[tuple[str, list[Finding]]] = []
    for f in findings:
        if runs and runs[-1][0] == f.advisory_id:
            runs[-1][1].append(f)
        else:
            runs.append((f.advisory_id, [f]))
    return runs


def _shell(store: Store) -> dict:
    """Counts for the top bar, shown on every page (SQL counts, never whole tables)."""
    rules = store.rule_state_counts()
    return {"open": store.count_findings(status="new"), "rules": rules.get("validated", 0),
            "review": rules.get("review", 0), "advisories": store.count_advisories()}


def _page_of(total: int, page_no: int) -> tuple[int, int]:
    """(page number clamped to the last page, number of pages)."""
    pages = max(1, -(-total // PAGE_SIZE))
    return min(max(1, page_no), pages), pages


LOCAL_HOSTS = ["127.0.0.1", "localhost", "::1", "[::1]"]


def _wants_json(request: Request) -> bool:
    """The dashboard's script asks for JSON; plain HTML forms get a redirect."""
    return "application/json" in request.headers.get("accept", "")


def _same_origin(request: Request) -> bool:
    """A browser form POST from another site carries that site's Origin (or Referer): refuse it.
    Requests with neither header (curl, scripts) are allowed - they can't ride a user's browser."""
    source = request.headers.get("origin") or request.headers.get("referer")
    if not source or source == "null":
        return source is None
    return urlsplit(source).netloc.lower() == (request.headers.get("host") or "").lower()


PUBLIC_PREFIXES = ("/static/",)
PUBLIC_PATHS = ("/login", "/healthz")


def create_app(db_path: Path | None = None, allowed_hosts: list[str] | None = None,
               require_login: bool | None = None) -> FastAPI:
    """`require_login`: True / False forces it; None (default) requires a sign-in as soon as at
    least one dashboard account exists (`aftershock user add`)."""
    path = Path(db_path) if db_path is not None else get_settings().db_path
    Store(path).close()  # create the schema up front
    throttle = LoginThrottle()

    app = FastAPI(title="Aftershock", docs_url=None, redoc_url=None, openapi_url=None)
    # Host check: a DNS-rebinding page (evil.example resolving to 127.0.0.1) sends its own Host.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts or LOCAL_HOSTS)

    def _login_required() -> bool:
        if require_login is not None:
            return require_login
        with open_store() as store:
            return store.count_users() > 0

    def _session_account(token: str) -> tuple[str, str] | None:
        with open_store() as store:
            return store.session_account(token_hash(token), SESSION_IDLE_MINUTES, SESSION_MAX_HOURS)

    def _cookie_name(request: Request) -> str:
        # Over https the __Host- prefix makes browsers refuse the cookie from other (sub)domains.
        return COOKIE_HTTPS if request.url.scheme == "https" else COOKIE

    def _session_token(request: Request) -> str:
        return request.cookies.get(_cookie_name(request), "")

    async def _sign_in_gate(request: Request):
        """None if the request may proceed (and request.state.user / .role are set), else the
        response. Without accounts (a dashboard on this computer only) the one local user is admin."""
        request.state.user = None
        request.state.role = None
        request.state.login = False
        p = request.url.path
        if p in PUBLIC_PATHS or p.startswith(PUBLIC_PREFIXES):
            return None
        if not await run_in_threadpool(_login_required):
            request.state.role = "admin"
            return None
        request.state.login = True
        token = _session_token(request)
        account = await run_in_threadpool(_session_account, token) if token else None
        if account:
            request.state.user, request.state.role = account
            return None
        if request.method in ("GET", "HEAD") and not _wants_json(request):
            target = p + (f"?{request.url.query}" if request.url.query else "")
            return RedirectResponse(f"/login?{urlencode({'next': _safe_next(target, '/')})}", status_code=303)
        if _wants_json(request):
            return JSONResponse({"error": "Your session has ended. Sign in again."}, status_code=401)
        return PlainTextResponse("sign-in required", status_code=401)

    @app.middleware("http")
    async def csrf_guard(request: Request, call_next):
        if request.method not in ("GET", "HEAD", "OPTIONS") and not _same_origin(request):
            response = PlainTextResponse("cross-site request refused", status_code=403)
        else:
            response = await _sign_in_gate(request)
            if response is None:
                try:
                    response = await call_next(request)
                except FormTooLarge:
                    response = PlainTextResponse("form too large", status_code=413)
        response.headers.update(SECURITY_HEADERS)
        if request.url.path.startswith("/static/") and response.status_code in (200, 304):
            # public files (stylesheet, script, fonts): keep a copy but check it is current each
            # time, so a page load does not download the fonts again
            response.headers["Cache-Control"] = "no-cache"
        return response

    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))  # autoescapes .html
    templates.env.globals["osv_link"] = osv_link
    templates.env.filters["ago"] = time_ago
    templates.env.filters["explain"] = explain_parts
    templates.env.filters["iso"] = lambda v: (_parse_time(v).isoformat().replace("+00:00", "Z") if _parse_time(v) else "")
    templates.env.filters["sev"] = severity_label
    templates.env.filters["runs"] = advisory_runs
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def can(request: Request, needed: str) -> bool:
        return has_role(getattr(request.state, "role", None), needed)

    def require(request: Request, needed: str, what: str) -> None:
        """Refuse (403) a change the signed-in account's role does not allow. Checked on the
        server for every change; the dashboard only hides buttons as a convenience."""
        if not can(request, needed):
            role = getattr(request.state, "role", None) or "none"
            log.warning("refused (role %s): user=%r %s", role, getattr(request.state, "user", None), what)
            raise HTTPException(status_code=403, detail=f"Your account ({role}) cannot {what}. "
                                                        f"It needs the {needed} role; ask an admin.")

    templates.env.globals["can"] = can

    def page(path: str, **kw):
        """A GET page that also answers HEAD (uptime checks, proxies)."""
        return app.api_route(path, methods=["GET", "HEAD"], **kw)

    def error_page(request: Request, status: int, message: str) -> HTMLResponse:
        return templates.TemplateResponse(
            request, "error.html", {"nav": "", "status": status, "message": message, "shell": None},
            status_code=status)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        message = exc.detail if isinstance(exc.detail, str) else "Request failed."
        if exc.status_code == 404 and message == "Not Found":
            message = "This page does not exist."
        if _wants_json(request):
            return JSONResponse({"error": message}, status_code=exc.status_code)
        return error_page(request, exc.status_code, message)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        where = ", ".join(str(e.get("loc", ["?"])[-1]) for e in exc.errors())
        return error_page(request, 404 if request.method in ("GET", "HEAD") else 400,
                          f"Invalid value for: {where}.")

    @contextmanager
    def open_store() -> Iterator[Store]:
        # One connection per request, opened and closed inside a single (sync) handler body so it
        # never crosses threads: sqlite3 connections are bound to the thread that created them.
        store = Store(path)
        try:
            yield store
        finally:
            store.close()

    def render(request: Request, name: str, store: Store | None = None, **context) -> HTMLResponse:
        if store is not None:
            context.setdefault("shell", _shell(store))
        return templates.TemplateResponse(request, name, context)

    @page("/", response_class=HTMLResponse)
    def overview(request: Request):
        with open_store() as store:
            rule_counts = store.rule_state_counts()
            finding_counts = store.finding_counts()
            triage, _ = store.query_findings(status="new", sort="severity", limit=8)
            review, _ = store.query_rules(state="review", limit=6)
            validated, _ = store.query_rules(state="validated", limit=6)
            advs = store.get_advisories({f.advisory_id for f in triage})
            watch = _watch_state(store)
            n_targets = store.count_targets("new")
            shell = _shell(store)
        return render(
            request, "overview.html", nav="overview", shell=shell,
            n_advisories=shell["advisories"], n_targets=n_targets,
            rule_counts={s: rule_counts.get(s, 0) for s in RULE_STATUSES},
            finding_counts={s: finding_counts.get(s, 0) for s in FINDING_STATUSES},
            n_rules=sum(rule_counts.values()), n_findings=sum(finding_counts.values()),
            triage=triage, advisories=advs, recent_rules=(review + validated)[:6],
            broad=review, watch=watch, labels=STATUS_LABELS, here="/",
        )

    @page("/advisories", response_class=HTMLResponse)
    def advisories(request: Request, q: str = "", page_no: int = Query(1, alias="page", ge=1)):
        q = q[:200]
        with open_store() as store:
            _, total = store.query_advisories(q, limit=0)
            page_no, pages = _page_of(total, page_no)
            advs, total = store.query_advisories(q, limit=PAGE_SIZE, offset=(page_no - 1) * PAGE_SIZE)
            ids = [a.id for a in advs]
            by_adv = store.advisory_rule_states(ids)
            open_by_adv = store.open_findings_by_advisory(ids)
            shell = _shell(store)
        query = {"q": q.strip()} if q.strip() else {}
        return render(request, "advisories.html", nav="advisories", shell=shell, advisories=advs,
                      rule_summary=by_adv, open_by_adv=Counter(open_by_adv), statuses=RULE_STATUSES, q=q,
                      page_no=page_no, pages=pages, total=total, query=query, page_size=PAGE_SIZE)

    @page("/advisories/{advisory_id}", response_class=HTMLResponse)
    def advisory_detail(request: Request, advisory_id: str):
        with open_store() as store:
            adv = store.get_advisory(advisory_id)
            if adv is None:
                raise HTTPException(status_code=404, detail=f"Advisory {advisory_id} is not in the database.")
            items = store.list_rules(advisory_id=adv.id)
            found, n_found = store.query_findings(advisory_id=adv.id, sort="newest", limit=PAGE_SIZE)
            shell = _shell(store)
        return render(request, "advisory.html", nav="advisories", shell=shell, advisory=adv, rules=items,
                      findings=found, n_findings=n_found, advisories={adv.id: adv}, labels=STATUS_LABELS,
                      statuses=FINDING_STATUSES, here=f"/advisories/{adv.id}")

    def _login_page(request: Request, status: int = 200, **ctx) -> HTMLResponse:
        ctx.setdefault("next", _safe_next(request.query_params.get("next"), "/"))
        return templates.TemplateResponse(request, "login.html", {"error": "", "username": "", **ctx},
                                          status_code=status)

    @page("/login", response_class=HTMLResponse)
    async def login_form(request: Request):
        if not await run_in_threadpool(_login_required):
            return RedirectResponse("/", status_code=303)
        token = _session_token(request)
        if token and await run_in_threadpool(_session_account, token):
            return RedirectResponse(_safe_next(request.query_params.get("next"), "/"), status_code=303)
        return _login_page(request)

    def _check_login(username: str, password: str) -> int | None:
        with open_store() as store:
            user = store.get_user(username)
            ok = verify_password(password, user["password_hash"] if user else None)
            if user is None or not ok:
                return None
            if needs_rehash(user["password_hash"]):  # upgrade hashes made with older settings
                store.update_password_hash(user["id"], hash_password(password))
            return user["id"]

    def _start_session(user_id: int, old_token: str) -> str:
        token, hashed = new_session_token()  # always a fresh token: no session fixation
        with open_store() as store:
            if old_token:
                store.delete_session(token_hash(old_token))
            store.create_session(user_id, hashed)
        return token

    @app.post("/login")
    async def login(request: Request):
        form = await _read_form(request)
        username = (form.get("username") or [""])[0].strip()[:64]
        password = (form.get("password") or [""])[0]
        nxt = _safe_next((form.get("next") or [None])[0], "/")
        client = request.client.host if request.client else "?"
        wait = throttle.begin(client, username)  # counted now, cleared on success
        if wait:
            log.warning("sign-in throttled: user=%r client=%s", username, client)
            minutes = max(1, round(wait / 60))
            return _login_page(request, 429, next=nxt, username=username,
                               error=f"Too many attempts. Try again in {minutes} minute{'' if minutes == 1 else 's'}.")
        if not LOGIN_SLOTS.acquire(blocking=False):
            throttle.cancel(client, username)  # no password was checked: not a failed attempt
            log.warning("sign-in refused, server busy: user=%r client=%s", username, client)
            return _login_page(request, 503, next=nxt, username=username,
                               error="The server is busy. Try again in a few seconds.")
        try:
            user_id = await run_in_threadpool(_check_login, username, password[:MAX_PASSWORD]) if username else None
        finally:
            LOGIN_SLOTS.release()
        if user_id is None:
            log.warning("sign-in failed: user=%r client=%s", username, client)
            return _login_page(request, 401, next=nxt, username=username, error="Wrong username or password.")
        throttle.succeeded(client, username)
        token = await run_in_threadpool(_start_session, user_id, _session_token(request))
        log.info("sign-in: user=%r client=%s", username, client)
        response = RedirectResponse(nxt, status_code=303)
        # No Max-Age/Expires: the cookie ends with the browser session; the server enforces the limits.
        response.set_cookie(_cookie_name(request), token, path="/", httponly=True, samesite="strict",
                            secure=request.url.scheme == "https")
        return response

    def _end_session(token: str) -> None:
        with open_store() as store:
            store.delete_session(token_hash(token))

    @app.post("/logout")
    async def logout(request: Request):
        token = _session_token(request)
        if token:
            await run_in_threadpool(_end_session, token)
            log.info("sign-out: user=%r", getattr(request.state, "user", None))
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(_cookie_name(request), path="/", httponly=True, samesite="strict",
                               secure=request.url.scheme == "https")
        return response

    @page("/healthz")
    def healthz():
        with open_store() as store:
            ok = store.ping()
        return PlainTextResponse("ok" if ok else "database unavailable", status_code=200 if ok else 503)

    def _update_rule_status(rule_id: int, status: str, actor: str = "",
                            reactivate: int | None = None) -> tuple[bool, str, str, dict | None]:
        """Change a rule's status. Returns (found, previous status, what happened, how to undo it:
        {"rule": id, "status": ..., "reactivate": id?} or None). Undo puts back exactly what was
        active before: undoing a restore re-activates the version that was active; undoing an
        accept or re-enable switches the rule off and re-activates the version it replaced."""
        with open_store() as store:
            rule = store.get_rule(rule_id)
            if rule is None:
                return False, "", "", None
            before = next((r for r in store.rule_versions(rule) if r.active and r.id != rule.id), None)
            store.set_rule_status(rule_id, status, actor, reactivate=reactivate)
        if status == "validated" and rule.superseded_by is not None:
            return True, rule.status, "restored", {"rule": before.id, "status": "validated"} if before else None
        if status == rule.status:
            return True, rule.status, "unchanged", None
        kind = {"validated": "accepted" if rule.status == "review" else "re-enabled",
                "rejected": "rejected" if rule.status == "review" else "retired",
                "review": "review"}[status]
        undo = {"rule": rule.id, "status": rule.status}
        if status == "validated" and before is not None:
            undo["reactivate"] = before.id
        return True, rule.status, kind, undo

    @app.post("/rules/{rule_id}/status")
    async def set_rule_status(request: Request, rule_id: int):
        require(request, "admin", "accept, retire or restore rules")
        form = await _read_form(request)
        status = (form.get("status") or [""])[0]
        if status not in ("validated", "rejected", "review"):
            raise HTTPException(status_code=400, detail="Invalid rule status.")
        raw = (form.get("reactivate") or [""])[0]  # sent only by Undo
        if raw and not raw.isdigit():
            raise HTTPException(status_code=400, detail="Invalid rule number.")
        try:
            ok, previous, kind, undo = await run_in_threadpool(_update_rule_status, rule_id, status,
                                                               request.state.user or "", int(raw) if raw else None)
        except ValueError as e:
            if _wants_json(request):
                return JSONResponse({"error": str(e)}, status_code=400)
            raise HTTPException(status_code=400, detail=str(e)) from e
        if not ok:
            raise HTTPException(status_code=404, detail=f"Rule #{rule_id} does not exist.")
        if _wants_json(request):
            return JSONResponse({"id": rule_id, "status": status, "previous": previous, "change": kind,
                                 "undo": undo})
        return RedirectResponse(f"/rules/{rule_id}", status_code=303)

    @page("/rules", response_class=HTMLResponse)
    def rules(request: Request, status: str | None = None, advisory: str | None = None,
              page_no: int = Query(1, alias="page", ge=1)):
        status = status if status in RULE_STATUSES else None
        advisory = (advisory or "")[:200] or None
        with open_store() as store:
            by_state = store.rule_state_counts(advisory_id=advisory)
            matching = by_state.get(status, 0) if status else sum(by_state.values())
            page_no, pages = _page_of(matching, page_no)
            items, _ = store.query_rules(state=status, advisory_id=advisory, limit=PAGE_SIZE,
                                         offset=(page_no - 1) * PAGE_SIZE)
            advs = store.get_advisories({r.advisory_id for r in items})
            shell = _shell(store)
        counts = {s: by_state.get(s, 0) for s in RULE_STATUSES}
        query = {k: v for k, v in (("status", status), ("advisory", advisory)) if v}
        return render(request, "rules.html", nav="rules", shell=shell, rules=items, status=status,
                      advisory=advisory, statuses=RULE_STATUSES, counts=counts, total=sum(by_state.values()),
                      advisories=advs, page_no=page_no, pages=pages, matching=matching, query=query,
                      page_size=PAGE_SIZE)

    @page("/rules/{rule_id}", response_class=HTMLResponse)
    def rule_detail(request: Request, rule_id: int):
        with open_store() as store:
            rule = store.get_rule(rule_id)
            advisory = store.get_advisory(rule.advisory_id) if rule else None
            n_findings = store.count_findings(rule_db_id=rule.id) if rule else 0
            versions = store.rule_versions(rule) if rule else []
            shell = _shell(store)
        if rule is None:
            raise HTTPException(status_code=404, detail=f"Rule #{rule_id} does not exist.")
        numbered = list(enumerate(versions, start=1))  # v1 is the oldest
        active = next(((n, r) for n, r in numbered if r.active and r.id != rule.id), None)
        return render(request, "rule.html", nav="rules", shell=shell, rule=rule, advisory=advisory,
                      n_findings=n_findings, versions=numbered, active_version=active)

    @page("/findings", response_class=HTMLResponse)
    def findings(request: Request, status: str | None = None, q: str = "", sort: str = "severity",
                 advisory: str | None = None, page_no: int = Query(1, alias="page", ge=1)):
        status = status if status in FINDING_STATUSES else None
        sort = sort if sort in ("severity", "newest", "oldest") else "severity"
        q = q[:200]
        advisory = (advisory or "")[:200] or None
        with open_store() as store:
            counts_all = store.finding_counts(advisory_id=advisory)
            # while searching, each tab counts the matches it would list
            counts_shown = store.finding_counts(advisory_id=advisory, q=q) if q.strip() else counts_all
            _, total = store.query_findings(status=status, q=q, advisory_id=advisory, limit=0)
            page_no, pages = _page_of(total, page_no)
            shown, total = store.query_findings(status=status, q=q, sort=sort, advisory_id=advisory,
                                                limit=PAGE_SIZE, offset=(page_no - 1) * PAGE_SIZE)
            advs = store.get_advisories({f.advisory_id for f in shown})
            shell = _shell(store)
        counts = {s: counts_shown.get(s, 0) for s in FINDING_STATUSES}
        query = {k: v for k, v in (("status", status), ("q", q.strip()), ("advisory", advisory),
                                   ("sort", sort if sort != "severity" else None)) if v}
        here = "/findings" + (f"?{urlencode({**query, **({'page': page_no} if page_no > 1 else {})})}"
                              if query or page_no > 1 else "")
        return render(request, "findings.html", nav="findings", shell=shell, findings=shown,
                      total=total, all_total=sum(counts_all.values()), match_total=sum(counts_shown.values()),
                      counts=counts, status=status, q=q,
                      sort=sort, advisory=advisory, page_no=page_no, pages=pages, query=query,
                      statuses=FINDING_STATUSES, labels=STATUS_LABELS, advisories=advs, here=here,
                      page_size=PAGE_SIZE)

    @page("/findings/{finding_id}", response_class=HTMLResponse)
    def finding_detail(request: Request, finding_id: int):
        with open_store() as store:
            f = store.get_finding(finding_id)
            if f is None:
                raise HTTPException(status_code=404, detail=f"Finding #{finding_id} does not exist.")
            rule = store.get_rule(f.rule_db_id)
            adv = store.get_advisory(f.advisory_id)
            others, _ = store.query_findings(advisory_id=f.advisory_id, exclude_id=f.id, sort="newest", limit=10)
            triaged_by, triaged_at = store.triage_info(f.id)
            position, in_order, before, after = store.triage_neighbours(f.id)
            first, _ = store.query_findings(status="new", sort="severity", limit=1)
            shell = _shell(store)
        code = _code_lines(f)
        # Where this finding sits in the triage queue (the Findings page's default order), so a
        # decision can be followed by the next one without going back to the list.
        if f.status == "new":
            pager = {"position": position, "total": in_order, "prev": before, "next": after}
        else:  # already triaged: point at the finding that followed it, or the top of the queue
            pager = {"position": 0, "total": max(0, in_order - 1), "prev": None,
                     "next": after or (first[0].id if first else None)}
        return render(request, "finding.html", nav="findings", shell=shell, f=f, rule=rule, advisory=adv,
                      others=others, statuses=FINDING_STATUSES, labels=STATUS_LABELS, code=code,
                      triaged_by=triaged_by, triaged_at=triaged_at, pager=pager,
                      here=f"/findings/{finding_id}")

    def _update_status(finding_id: int, status: str, actor: str = "") -> tuple[bool, str, dict]:
        with open_store() as store:
            before = store.get_finding(finding_id)
            ok = store.set_finding_status(finding_id, status, actor)
            by_status = store.finding_counts()
        counts = {s: by_status.get(s, 0) for s in FINDING_STATUSES}
        return ok, before.status if before else "", counts

    @app.post("/findings/{finding_id}/status")
    async def set_status(request: Request, finding_id: int):
        require(request, "triager", "triage findings")
        # Parse the urlencoded form ourselves: avoids a python-multipart dependency.
        form = await _read_form(request)
        status = (form.get("status") or [""])[0]
        if status not in FINDING_STATUSES:
            raise HTTPException(status_code=400, detail="Invalid finding status.")
        ok, previous, counts = await run_in_threadpool(_update_status, finding_id, status, request.state.user or "")
        if not ok:
            raise HTTPException(status_code=404, detail=f"Finding #{finding_id} does not exist.")
        if _wants_json(request):
            return JSONResponse({"id": finding_id, "status": status, "previous": previous, "counts": counts})
        nxt = (form.get("next") or [None])[0]
        if nxt is None:  # fall back to the Referer, if it is this site
            ref, base = request.headers.get("referer", ""), str(request.base_url)
            nxt = "/" + ref[len(base):] if ref.startswith(base) else None
        return RedirectResponse(_safe_next(nxt), status_code=303)

    @page("/export/rules.yaml")
    def export_rules():
        with open_store() as store:
            text = build_rule_pack(store.list_rules(), _advisory_map(store))
        return Response(
            text,
            media_type="text/yaml; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="aftershock-rules.yaml"'},
        )

    @page("/export/findings.sarif")
    def export_sarif():
        with open_store() as store:
            items = [f for f in store.list_findings() if f.status != "dismissed"]
            rules_by_id = {r.id: r for r in store.list_rules()}
            sarif = findings_to_sarif(items, rules_by_id, _advisory_map(store))
        return Response(
            json.dumps(sarif, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="aftershock.sarif"'},
        )

    return app
