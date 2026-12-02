"""Triage dashboard: browse advisories, rules and findings; confirm / dismiss findings; export.

Server-rendered with Jinja2 (autoescape on), plain HTML forms, no JavaScript. No auth: it is meant
to bind to 127.0.0.1 only (see `aftershock serve`). Defences: Host allow-list (DNS rebinding),
same-origin check on POST (CSRF), no framing (clickjacking), small form bodies only.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import (
    HTMLResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from aftershock.config import get_settings
from aftershock.db import Store
from aftershock.export import build_rule_pack, findings_to_sarif, osv_link
from aftershock.models import Advisory

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
RULE_STATUSES = ("draft", "validated", "rejected")
FINDING_STATUSES = ("new", "confirmed", "dismissed")
STATUS_LABELS = {"confirmed": "Confirm", "dismissed": "Dismiss", "new": "Reset to new"}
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


LOCAL_HOSTS = ["127.0.0.1", "localhost", "::1", "[::1]"]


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

    def page(path: str, **kw):
        """A GET page that also answers HEAD (uptime checks, proxies)."""
        return app.api_route(path, methods=["GET", "HEAD"], **kw)

    def error_page(request: Request, status: int, message: str) -> HTMLResponse:
        return templates.TemplateResponse(
            request, "error.html", {"nav": "", "status": status, "message": message}, status_code=status)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        message = exc.detail if isinstance(exc.detail, str) else "Request failed."
        if exc.status_code == 404 and message == "Not Found":
            message = "This page does not exist."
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

    def render(request: Request, name: str, **context) -> HTMLResponse:
        return templates.TemplateResponse(request, name, context)

    @page("/", response_class=HTMLResponse)
    def overview(request: Request):
        with open_store() as store:
            rules = store.list_rules()
            findings = store.list_findings()
            n_advisories = len(store.list_advisories())
        return render(
            request,
            "overview.html",
            nav="overview",
            n_advisories=n_advisories,
            rule_counts={s: sum(r.status == s for r in rules) for s in RULE_STATUSES},
            finding_counts={s: sum(f.status == s for f in findings) for s in FINDING_STATUSES},
            n_rules=len(rules),
            n_findings=len(findings),
            recent=findings[:10],
        )

    @page("/advisories", response_class=HTMLResponse)
    def advisories(request: Request):
        with open_store() as store:
            advs = store.list_advisories()
            rules = store.list_rules()
        by_adv: dict[str, Counter] = {}
        for r in rules:
            by_adv.setdefault(r.advisory_id, Counter())[r.status] += 1
        return render(
            request,
            "advisories.html",
            nav="advisories",
            advisories=advs,
            rule_summary=by_adv,
            statuses=RULE_STATUSES,
        )

    @page("/advisories/{advisory_id}", response_class=HTMLResponse)
    def advisory_detail(request: Request, advisory_id: str):
        with open_store() as store:
            adv = store.get_advisory(advisory_id)
            if adv is None:
                raise HTTPException(status_code=404, detail=f"Advisory {advisory_id} is not in the database.")
            items = store.list_rules(advisory_id=adv.id)
            found = store.list_findings(advisory_id=adv.id)
        return render(request, "advisory.html", nav="advisories", advisory=adv, rules=items,
                      findings=found, labels=STATUS_LABELS, statuses=FINDING_STATUSES,
                      here=f"/advisories/{adv.id}")

    @page("/healthz")
    def healthz():
        with open_store() as store:
            ok = store.ping()
        return PlainTextResponse("ok" if ok else "database unavailable", status_code=200 if ok else 503)

    def _update_rule_status(rule_id: int, status: str) -> bool:
        with open_store() as store:
            return store.set_rule_status(rule_id, status)

    @app.post("/rules/{rule_id}/status")
    async def set_rule_status(request: Request, rule_id: int):
        form = await _read_form(request)
        status = (form.get("status") or [""])[0]
        if status not in ("validated", "rejected"):
            raise HTTPException(status_code=400, detail="Invalid rule status.")
        try:
            ok = await run_in_threadpool(_update_rule_status, rule_id, status)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        if not ok:
            raise HTTPException(status_code=404, detail=f"Rule #{rule_id} does not exist.")
        return RedirectResponse(f"/rules/{rule_id}", status_code=303)

    @page("/rules", response_class=HTMLResponse)
    def rules(request: Request, status: str | None = None, advisory: str | None = None):
        status = status if status in RULE_STATUSES else None
        with open_store() as store:
            items = store.list_rules(status=status, advisory_id=advisory or None)
        return render(
            request,
            "rules.html",
            nav="rules",
            rules=items,
            status=status,
            advisory=advisory,
            statuses=RULE_STATUSES,
        )

    @page("/rules/{rule_id}", response_class=HTMLResponse)
    def rule_detail(request: Request, rule_id: int):
        with open_store() as store:
            rule = store.get_rule(rule_id)
            advisory = store.get_advisory(rule.advisory_id) if rule else None
        if rule is None:
            raise HTTPException(status_code=404, detail=f"Rule #{rule_id} does not exist.")
        return render(request, "rule.html", nav="rules", rule=rule, advisory=advisory)

    @page("/findings", response_class=HTMLResponse)
    def findings(request: Request, status: str | None = None):
        status = status if status in FINDING_STATUSES else None
        with open_store() as store:
            items = store.list_findings(status=status)
        return render(
            request,
            "findings.html",
            nav="findings",
            findings=items,
            status=status,
            statuses=FINDING_STATUSES,
            labels=STATUS_LABELS,
            here="/findings" + (f"?status={status}" if status else ""),
        )

    def _update_status(finding_id: int, status: str) -> bool:
        with open_store() as store:
            return store.set_finding_status(finding_id, status)

    @app.post("/findings/{finding_id}/status")
    async def set_status(request: Request, finding_id: int):
        # Parse the urlencoded form ourselves: avoids a python-multipart dependency.
        form = await _read_form(request)
        status = (form.get("status") or [""])[0]
        if status not in FINDING_STATUSES:
            raise HTTPException(status_code=400, detail="Invalid finding status.")
        if not await run_in_threadpool(_update_status, finding_id, status):
            raise HTTPException(status_code=404, detail=f"Finding #{finding_id} does not exist.")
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
