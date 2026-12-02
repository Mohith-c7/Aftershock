"""Triage dashboard: browse advisories, rules and findings; confirm / dismiss findings; export.

Server-rendered with Jinja2 (autoescape on), plain HTML forms, no JavaScript. No auth: it is meant
to bind to 127.0.0.1 only (see `aftershock serve`). Defences: Host allow-list (DNS rebinding),
same-origin check on POST (CSRF), no framing (clickjacking), small form bodies only.
"""

from __future__ import annotations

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

from aftershock.config import get_settings
from aftershock.db import Store
from aftershock.export import build_rule_pack, findings_to_sarif, osv_link
from aftershock.models import Advisory, Finding

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
STATIC_DIR = Path(__file__).resolve().parent / "static"
PAGE_SIZE = 50
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3}
RULE_STATUSES = ("validated", "review", "rejected", "draft")
FINDING_STATUSES = ("new", "confirmed", "dismissed")
STATUS_LABELS = {"confirmed": "Confirm", "dismissed": "Dismiss", "new": "Reopen"}
MAX_FORM_BYTES = 4096  # the triage forms post two short fields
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


def _sev_rank(adv: Advisory | None) -> int:
    return SEVERITY_ORDER.get((adv.severity if adv else "").strip().upper(), 4)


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


def _shell(store: Store) -> dict:
    """Counts for the sidebar, shown on every page."""
    findings = store.list_findings(status="new")
    return {"open": len(findings), "rules": len(store.list_rules(status="validated")),
            "review": len(store.list_rules(status="review")),
            "advisories": len(store.list_advisories())}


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


def create_app(db_path: Path | None = None, allowed_hosts: list[str] | None = None) -> FastAPI:
    path = Path(db_path) if db_path is not None else get_settings().db_path
    Store(path).close()  # create the schema up front

    app = FastAPI(title="Aftershock", docs_url=None, redoc_url=None, openapi_url=None)
    # Host check: a DNS-rebinding page (evil.example resolving to 127.0.0.1) sends its own Host.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts or LOCAL_HOSTS)

    @app.middleware("http")
    async def csrf_guard(request: Request, call_next):
        if request.method not in ("GET", "HEAD", "OPTIONS") and not _same_origin(request):
            response = PlainTextResponse("cross-site request refused", status_code=403)
        else:
            try:
                response = await call_next(request)
            except FormTooLarge:
                response = PlainTextResponse("form too large", status_code=413)
        response.headers.update(SECURITY_HEADERS)
        return response

    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))  # autoescapes .html
    templates.env.globals["osv_link"] = osv_link
    templates.env.filters["ago"] = time_ago
    templates.env.filters["explain"] = explain_parts
    templates.env.filters["iso"] = lambda v: (_parse_time(v).isoformat().replace("+00:00", "Z") if _parse_time(v) else "")
    templates.env.filters["sev"] = severity_label
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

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
            rules = store.list_rules()
            findings = store.list_findings()
            advs = _advisory_map(store)
            watch = _watch_state(store)
            shell = _shell(store)
        open_findings = [f for f in findings if f.status == "new"]
        triage = sorted(open_findings, key=lambda f: (_sev_rank(advs.get(f.advisory_id)), -(f.id or 0)))[:8]
        validated = [r for r in rules if r.status == "validated"]
        review = [r for r in rules if r.status == "review"]
        broad = review
        return render(
            request, "overview.html", nav="overview", shell=shell,
            n_advisories=len(advs),
            rule_counts={s: sum(r.status == s for r in rules) for s in RULE_STATUSES},
            finding_counts={s: sum(f.status == s for f in findings) for s in FINDING_STATUSES},
            n_rules=len(rules), n_findings=len(findings),
            triage=triage, advisories=advs, recent_rules=(sorted(review, key=lambda r: -(r.id or 0))
                                    + sorted(validated, key=lambda r: -(r.id or 0)))[:6],
            broad=broad, watch=watch, labels=STATUS_LABELS, here="/",
        )

    @page("/advisories", response_class=HTMLResponse)
    def advisories(request: Request, q: str = ""):
        with open_store() as store:
            advs = store.list_advisories()
            rules = store.list_rules()
            findings = store.list_findings()
            shell = _shell(store)
        by_adv: dict[str, Counter] = {}
        for r in rules:
            by_adv.setdefault(r.advisory_id, Counter())[r.status] += 1
        open_by_adv = Counter(f.advisory_id for f in findings if f.status != "dismissed")
        if q.strip():
            needle = q.strip().lower()
            advs = [a for a in advs if needle in " ".join([a.id, *a.aliases, a.package, a.summary]).lower()]
        advs.sort(key=lambda a: (_sev_rank(a), a.id))
        return render(request, "advisories.html", nav="advisories", shell=shell, advisories=advs,
                      rule_summary=by_adv, open_by_adv=open_by_adv, statuses=RULE_STATUSES, q=q)

    @page("/advisories/{advisory_id}", response_class=HTMLResponse)
    def advisory_detail(request: Request, advisory_id: str):
        with open_store() as store:
            adv = store.get_advisory(advisory_id)
            if adv is None:
                raise HTTPException(status_code=404, detail=f"Advisory {advisory_id} is not in the database.")
            items = store.list_rules(advisory_id=adv.id)
            found = store.list_findings(advisory_id=adv.id)
            shell = _shell(store)
        return render(request, "advisory.html", nav="advisories", shell=shell, advisory=adv, rules=items,
                      findings=found, advisories={adv.id: adv}, labels=STATUS_LABELS,
                      statuses=FINDING_STATUSES, here=f"/advisories/{adv.id}")

    @page("/healthz")
    def healthz():
        with open_store() as store:
            ok = store.ping()
        return PlainTextResponse("ok" if ok else "database unavailable", status_code=200 if ok else 503)

    def _update_rule_status(rule_id: int, status: str) -> tuple[bool, str]:
        with open_store() as store:
            rule = store.get_rule(rule_id)
            previous = rule.status if rule else ""
            return store.set_rule_status(rule_id, status), previous

    @app.post("/rules/{rule_id}/status")
    async def set_rule_status(request: Request, rule_id: int):
        form = await _read_form(request)
        status = (form.get("status") or [""])[0]
        if status not in ("validated", "rejected", "review"):
            raise HTTPException(status_code=400, detail="Invalid rule status.")
        try:
            ok, previous = await run_in_threadpool(_update_rule_status, rule_id, status)
        except ValueError as e:
            if _wants_json(request):
                return JSONResponse({"error": str(e)}, status_code=400)
            raise HTTPException(status_code=400, detail=str(e)) from e
        if not ok:
            raise HTTPException(status_code=404, detail=f"Rule #{rule_id} does not exist.")
        if _wants_json(request):
            return JSONResponse({"id": rule_id, "status": status, "previous": previous})
        return RedirectResponse(f"/rules/{rule_id}", status_code=303)

    @page("/rules", response_class=HTMLResponse)
    def rules(request: Request, status: str | None = None, advisory: str | None = None):
        status = status if status in RULE_STATUSES else None
        with open_store() as store:
            every = store.list_rules(advisory_id=advisory or None)
            advs = _advisory_map(store)
            shell = _shell(store)
        counts = {s: sum(r.status == s for r in every) for s in RULE_STATUSES}
        items = [r for r in every if not status or r.status == status]
        items.sort(key=lambda r: -(r.id or 0))
        return render(request, "rules.html", nav="rules", shell=shell, rules=items, status=status,
                      advisory=advisory, statuses=RULE_STATUSES, counts=counts, total=len(every),
                      advisories=advs)

    @page("/rules/{rule_id}", response_class=HTMLResponse)
    def rule_detail(request: Request, rule_id: int):
        with open_store() as store:
            rule = store.get_rule(rule_id)
            advisory = store.get_advisory(rule.advisory_id) if rule else None
            found = [f for f in store.list_findings(advisory_id=rule.advisory_id)
                     if f.rule_db_id == rule.id] if rule else []
            shell = _shell(store)
        if rule is None:
            raise HTTPException(status_code=404, detail=f"Rule #{rule_id} does not exist.")
        return render(request, "rule.html", nav="rules", shell=shell, rule=rule, advisory=advisory,
                      n_findings=len(found))

    @page("/findings", response_class=HTMLResponse)
    def findings(request: Request, status: str | None = None, q: str = "", sort: str = "severity",
                 page_no: int = Query(1, alias="page", ge=1)):
        status = status if status in FINDING_STATUSES else None
        sort = sort if sort in ("severity", "newest", "oldest") else "severity"
        with open_store() as store:
            every = store.list_findings()
            advs = _advisory_map(store)
            shell = _shell(store)
        counts = {s: sum(f.status == s for f in every) for s in FINDING_STATUSES}
        items = [f for f in every if not status or f.status == status]
        if q.strip():
            needle = q.strip().lower()

            def hay(f: Finding) -> str:
                a = advs.get(f.advisory_id)
                return " ".join([f.advisory_id, f.target, f.path, f.snippet,
                                 a.package if a else "", a.summary if a else ""]).lower()
            items = [f for f in items if needle in hay(f)]
        if sort == "severity":
            items.sort(key=lambda f: (_sev_rank(advs.get(f.advisory_id)), -(f.id or 0)))
        else:
            items.sort(key=lambda f: f.id or 0, reverse=sort == "newest")
        pages = max(1, -(-len(items) // PAGE_SIZE))
        page_no = min(page_no, pages)
        shown = items[(page_no - 1) * PAGE_SIZE: page_no * PAGE_SIZE]
        query = {k: v for k, v in (("status", status), ("q", q.strip()), ("sort", sort if sort != "severity" else None)) if v}
        here = "/findings" + (f"?{urlencode({**query, **({'page': page_no} if page_no > 1 else {})})}"
                              if query or page_no > 1 else "")
        return render(request, "findings.html", nav="findings", shell=shell, findings=shown,
                      total=len(items), all_total=len(every), counts=counts, status=status, q=q, sort=sort,
                      page_no=page_no, pages=pages, query=query, statuses=FINDING_STATUSES,
                      labels=STATUS_LABELS, advisories=advs, here=here)

    @page("/findings/{finding_id}", response_class=HTMLResponse)
    def finding_detail(request: Request, finding_id: int):
        with open_store() as store:
            f = store.get_finding(finding_id)
            if f is None:
                raise HTTPException(status_code=404, detail=f"Finding #{finding_id} does not exist.")
            rule = store.get_rule(f.rule_db_id)
            adv = store.get_advisory(f.advisory_id)
            others = [o for o in store.list_findings(advisory_id=f.advisory_id) if o.id != f.id][:10]
            shell = _shell(store)
        code = _code_lines(f)
        return render(request, "finding.html", nav="findings", shell=shell, f=f, rule=rule, advisory=adv,
                      others=others, statuses=FINDING_STATUSES, labels=STATUS_LABELS, code=code,
                      here=f"/findings/{finding_id}")

    def _update_status(finding_id: int, status: str) -> tuple[bool, str, dict]:
        with open_store() as store:
            before = store.get_finding(finding_id)
            ok = store.set_finding_status(finding_id, status)
            everything = store.list_findings()
        counts = {s: sum(f.status == s for f in everything) for s in FINDING_STATUSES}
        return ok, before.status if before else "", counts

    @app.post("/findings/{finding_id}/status")
    async def set_status(request: Request, finding_id: int):
        # Parse the urlencoded form ourselves: avoids a python-multipart dependency.
        form = await _read_form(request)
        status = (form.get("status") or [""])[0]
        if status not in FINDING_STATUSES:
            raise HTTPException(status_code=400, detail="Invalid finding status.")
        ok, previous, counts = await run_in_threadpool(_update_status, finding_id, status)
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
