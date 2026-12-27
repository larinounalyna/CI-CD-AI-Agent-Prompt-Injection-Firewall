"""POST /scan inspection API.

Run from this folder:  uvicorn app:create_app --factory --port 8000
"""
import logging
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, ConfigDict, Field, field_validator

from classifier import Classifier
from config import Settings, load_settings
from inspector import inspect
from local_model import Cascade
from storage import ScanStore

MAX_CONTENT_CHARS = 100_000   # above Layer 1's 20,000 limit the verdict is BLOCK
MAX_BODY_BYTES = 700_000      # room for 100,000 JSON-escaped characters
DASHBOARD = Path(__file__).resolve().parent.parent / "Dashboard"
log = logging.getLogger("firewall")


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    source_type: Literal["pr_description", "pr_comment", "commit_msg", "diff"]
    content: str = Field(max_length=MAX_CONTENT_CHARS)
    repo: str = Field(pattern=r"^[A-Za-z0-9_.\-]{1,100}/[A-Za-z0-9_.\-]{1,100}$")
    pr_number: int = Field(ge=1, le=2_147_483_647)

    @field_validator("content")
    @classmethod
    def valid_unicode(cls, value: str) -> str:
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("content contains invalid Unicode") from None
        return value


class ScanResponse(BaseModel):
    scan_id: int | None
    timestamp: str
    verdict: Literal["PASS", "SANITIZE", "BLOCK"]
    risk_score: float
    triggered_rules: list[str]
    explanation: str
    sanitized_content: str


class BodyLimit:
    """Reject oversized bodies before they are parsed, chunked uploads included."""

    def __init__(self, app, limit: int):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        body, more = bytearray(), True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > self.limit:
                return await JSONResponse({"detail": "Request body too large"}, 413)(scope, receive, send)
        sent = False

        async def replay():
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay, send)


def create_app(settings: Settings | None = None, classifier=None) -> FastAPI:
    settings = settings or load_settings()
    if not settings.layer2_enabled:
        classifier = None
        log.warning("Layer 2 is DISABLED: only heuristics are running")
    elif classifier is None:
        classifier = Classifier(settings)
        if not settings.classifier_ready:
            log.warning("LLM_API_KEY/LLM_MODEL missing: scans will be BLOCKED (fail closed)")
        if settings.model_dir and (Path(settings.model_dir) / "model.safetensors").is_file():
            classifier = Cascade(classifier, settings.model_dir)
        else:
            log.warning("Local model not found: using the LLM judge only")
    if not settings.api_token:
        log.warning("FIREWALL_API_TOKEN is not set: POST /scan is unauthenticated")

    store = ScanStore(settings.db_path)
    app = FastAPI(title="CI/CD Prompt Injection Firewall", version="1.0.0")
    app.add_middleware(BodyLimit, limit=MAX_BODY_BYTES)
    if not settings.api_token or settings.public_scan_log:
        # Unauthenticated access is for this machine only; this also stops DNS rebinding.
        app.add_middleware(TrustedHostMiddleware,
                           allowed_hosts=["localhost", "127.0.0.1", "testserver"])

    def check_token(request: Request) -> None:
        supplied = request.headers.get("authorization", "").encode()
        if settings.api_token and not secrets.compare_digest(
                supplied, f"Bearer {settings.api_token}".encode()):
            raise HTTPException(401, "Missing or invalid token")

    def check_read(request: Request) -> None:
        if not settings.public_scan_log:
            check_token(request)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_: Request, exc: RequestValidationError):
        # Report which field is wrong without echoing attacker input back.
        errors = [{"field": ".".join(map(str, e["loc"]))[:100], "error": e["type"]}
                  for e in exc.errors()[:10]]
        return JSONResponse({"detail": errors}, 422)

    # Plain "def": FastAPI runs it in a thread pool, so a slow LLM does not stall others.
    @app.post("/scan", response_model=ScanResponse, dependencies=[Depends(check_token)])
    def scan(body: ScanRequest):
        try:
            result = inspect(body.source_type, body.content, body.repo, body.pr_number, classifier)
        except Exception:
            log.exception("Scan failed")
            result = {"verdict": "BLOCK", "risk_score": 1.0, "triggered_rules": ["scan_error"],
                      "explanation": "Blocked: the scan failed (fail closed).", "sanitized_content": ""}
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            scan_id = store.save({**body.model_dump(), **result, "timestamp": timestamp})
        except sqlite3.Error:
            log.exception("Could not write the scan log")
            scan_id = None
        return {**result, "scan_id": scan_id, "timestamp": timestamp}

    @app.get("/scans", dependencies=[Depends(check_read)])
    def scans(limit: int = Query(100, ge=1, le=500)):
        return store.recent(limit)

    @app.get("/health")
    def health():
        layer2 = ("disabled" if classifier is None
                  else "ready" if settings.classifier_ready else "not_configured")
        return {"status": "ok", "layer2": layer2,
                "local_model": "loaded" if isinstance(classifier, Cascade) else "absent"}

    if DASHBOARD.is_dir():  # same origin as the API, so no CORS is needed
        app.mount("/dashboard", StaticFiles(directory=DASHBOARD), name="dashboard")
        app.get("/", include_in_schema=False)(
            lambda: RedirectResponse("/dashboard/dashboard.html"))
    return app
