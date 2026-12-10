"""AbuseCVE – Main FastAPI application entry point."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings

# Configure logging
logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application startup/shutdown lifecycle."""
    if settings.is_production:
        problems = settings.validate_for_production()
        if problems:
            for p in problems:
                logger.critical("Refusing to start: %s", p)
            raise RuntimeError("Insecure production configuration: " + "; ".join(problems))
    logger.info("AbuseSuite API starting")
    from app.engine.rule_loader import load_rules, set_rules_path
    if settings.rules_file_path:
        set_rules_path(settings.rules_file_path)
    load_rules()
    logger.info("Filter rules loaded")
    yield
    logger.info("AbuseSuite API shutting down")


app = FastAPI(
    title="AbuseSuite API",
    description="CVE monitoring, filtering and alerting; IP and file-hash reputation.",
    version="2.0.0",
    lifespan=lifespan,
    docs_url=None if settings.is_production else "/api/docs",
    redoc_url=None,
    openapi_url=None if settings.is_production else "/api/openapi.json",
)

# The web app is served from the same origin as the API, so CORS is only
# needed for explicitly configured extra origins (e.g. a dev server).
_origins = [o.strip() for o in settings.allowed_origins.split(",") if o.strip()]
if _origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "X-Auth-Token"],
    )


@app.middleware("http")
async def auth_middleware(request, call_next):
    """Resolve the session and enforce app.security.policy for /api routes."""
    from fastapi.responses import JSONResponse

    from app.security import policy, sessions

    path = request.url.path
    user = None
    if path.startswith("/api/"):
        user = await sessions.get_session(sessions.token_from_request(request))
    request.state.user = user

    if path.startswith("/api/") and request.method != "OPTIONS":
        level = policy.required_level(request.method, path)
        toggles = await sessions.load_toggles() if level.startswith("toggle:") else {}
        allowed, status, reason = policy.check(level, user, toggles)
        if not allowed:
            return JSONResponse({"detail": reason}, status_code=status)

    response = await call_next(request)
    if path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


# ── Register API routes ──────────────────────────────
from app.api.routes_dashboard import router as dashboard_router
from app.api.routes_filters import router as filters_router
from app.api.routes_cves import router as cves_router
from app.api.routes_alerts import router as alerts_router
from app.api.routes_ka import router as ka_router
from app.api.routes_test import router as test_router
from app.api.routes_health import router as health_router
from app.api.routes_logs import router as logs_router
from app.api.routes_integrations import router as integrations_router
from app.api.routes_export import router as export_router
from app.api.routes_vendor_product import router as vendor_product_router
from app.api.routes_feedback import router as feedback_router
from app.api.routes_auth import router as auth_router
from app.api.routes_users import router as users_router
from app.api.routes_audit import router as audit_router
from app.api.routes_intel import router as intel_router
from app.api.routes_settings import router as settings_router

app.include_router(auth_router)
app.include_router(users_router)
app.include_router(audit_router)
app.include_router(intel_router)
app.include_router(settings_router)
app.include_router(dashboard_router)
app.include_router(filters_router)
app.include_router(cves_router)
app.include_router(alerts_router)
app.include_router(ka_router)
app.include_router(test_router)
app.include_router(health_router)
app.include_router(logs_router)
app.include_router(integrations_router)
app.include_router(export_router)
app.include_router(vendor_product_router)
app.include_router(feedback_router)


@app.get("/api/health")
async def health_check():
    """Simple health check endpoint used by Docker/Nginx."""
    return {"status": "ok", "service": "abusesuite-api"}


@app.get("/api/health/deep")
async def deep_health_check(request: Request):
    """Postgres, Redis, workers, scheduler, mail relay, source freshness.
    503 when a critical component is down (Kuma HTTP monitor). Anonymous
    callers get statuses only; signed-in users also get details."""
    from fastapi.responses import JSONResponse
    from app.services.deep_health import probe
    code, body = await probe(detailed=getattr(request.state, "user", None) is not None)
    return JSONResponse(body, status_code=code)
