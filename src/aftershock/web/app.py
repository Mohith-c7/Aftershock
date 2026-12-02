"""Triage dashboard: browse advisories, rules and findings; confirm / dismiss findings; export.

Server-rendered with Jinja2 (autoescape on), plain HTML forms, no JavaScript. No auth: it is meant
to bind to 127.0.0.1 only (see `aftershock serve`).
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import (
    HTMLResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from aftershock.config import get_settings
from aftershock.db import Store
from aftershock.export import build_rule_pack, findings_to_sarif, osv_link
from aftershock.models import Advisory

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
RULE_STATUSES = ("draft", "validated", "rejected")
FINDING_STATUSES = ("new", "confirmed", "dismissed")
STATUS_LABELS = {"confirmed": "Confirm", "dismissed": "Dismiss", "new": "Reset to new"}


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
            return PlainTextResponse("cross-site request refused", status_code=403)
        return await call_next(request)

    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))  # autoescapes .html
    templates.env.globals["osv_link"] = osv_link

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

    @app.get("/", response_class=HTMLResponse)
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

    @app.get("/advisories", response_class=HTMLResponse)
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

    @app.get("/rules", response_class=HTMLResponse)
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

    @app.get("/rules/{rule_id}", response_class=HTMLResponse)
    def rule_detail(request: Request, rule_id: int):
        with open_store() as store:
            rule = store.get_rule(rule_id)
            advisory = store.get_advisory(rule.advisory_id) if rule else None
        if rule is None:
            raise HTTPException(status_code=404, detail="rule not found")
        return render(request, "rule.html", nav="rules", rule=rule, advisory=advisory)

    @app.get("/findings", response_class=HTMLResponse)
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
        form = parse_qs((await request.body()).decode("utf-8", "replace"))
        status = (form.get("status") or [""])[0]
        if status not in FINDING_STATUSES:
            raise HTTPException(status_code=400, detail="invalid status")
        if not await run_in_threadpool(_update_status, finding_id, status):
            raise HTTPException(status_code=404, detail="finding not found")
        nxt = (form.get("next") or [None])[0]
        if nxt is None:  # fall back to the Referer, if it is this site
            ref, base = request.headers.get("referer", ""), str(request.base_url)
            nxt = "/" + ref[len(base):] if ref.startswith(base) else None
        return RedirectResponse(_safe_next(nxt), status_code=303)

    @app.get("/export/rules.yaml")
    def export_rules():
        with open_store() as store:
            text = build_rule_pack(store.list_rules(), _advisory_map(store))
        return Response(
            text,
            media_type="text/yaml; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="aftershock-rules.yaml"'},
        )

    @app.get("/export/findings.sarif")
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
