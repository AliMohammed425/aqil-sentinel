import logging
import os
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend import (
    exercises,
    federation,
    gateway,
    identity,
    inventory,
    review,
    scanners,
    skill_reviews,
)
from backend.adapters import api as adapters

VERSION = "0.10.0-dev"
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("aqil")
app = FastAPI(
    docs_url=None,
    redoc_url=None,
    title="AQIL Sentinel",
    version=VERSION,
    description="Phases 10–25 offline lifecycle exercises; no operational security actions.",
)
URL = os.getenv("DATABASE_URL", "")

app.add_middleware(
    TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"]
)
app.include_router(identity.router)
app.include_router(gateway.router)
app.include_router(adapters.router)
app.include_router(inventory.router)
app.include_router(scanners.router)
app.include_router(exercises.router)
app.include_router(review.router)
app.include_router(skill_reviews.router)


@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    return JSONResponse(status_code=422, content={"detail": "Invalid request"})


@app.middleware("http")
async def audit(request: Request, call_next):
    start = time.monotonic()
    rid = str(uuid.uuid4())
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = rid
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    )
    log.info(
        "request_id=%s method=%s status=%s duration_ms=%d",
        rid,
        request.method,
        response.status_code,
        (time.monotonic() - start) * 1000,
    )
    return response


@app.get("/api/v1/health")
def health():
    return {"status": "ok", "service": "aqil-sentinel"}


@app.get("/api/v1/version")
def version():
    return {"version": VERSION, "phase": 10, "baseline": "2.5", "mode": "development"}


@app.get("/api/v1/status")
def status():
    return {
        "phase_0": "approved",
        "phase_1": "approved",
        "phase_2": "approved",
        "phase_3": "approved",
        "phase_4": "approved",
        "phase_5": "approved",
        "phase_6": "approved",
        "live_cloud_validation": "deferred",
        "phase_7": "approved",
        "phase_8": "approved",
        "phase_9": "approved",
        **{f"phase_{n}": "development_authorized" for n in range(10, 26)},
        "operations_enabled": False,
        "auth_mode": identity.mode(),
        "database_configured": bool(URL),
    }


@app.get("/api/v1/ready")
def ready():
    if not URL:
        return JSONResponse(
            status_code=503,
            content={"status": "not_ready", "database": "not_configured"},
        )
    engine = None
    try:
        engine = create_engine(
            URL,
            pool_pre_ping=True,
            connect_args={"connect_timeout": 3} if URL.startswith("postgresql") else {},
        )
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            if (
                conn.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar_one()
                != "0011_skill_reviews"
            ):
                return JSONResponse(status_code=503, content={"status": "not_ready", "database": "schema_mismatch"})
            if conn.dialect.name != "postgresql":
                return JSONResponse(status_code=503, content={"status": "not_ready", "database": "postgresql_required"})
            # The web login must only use scoped functions, never direct table access.
            protected = conn.scalar(text("""
                SELECT count(*) FROM pg_class c
                WHERE c.relnamespace = 'public'::regnamespace
                  AND c.relkind = 'r' AND c.relrowsecurity
                  AND c.relname IN (
                    'tenants', 'provider_accounts', 'provider_connections', 'image_families',
                    'image_versions', 'artifacts', 'artifact_observations', 'artifact_lineage',
                    'evidence', 'sboms', 'software_components', 'scan_jobs',
                    'scan_results', 'findings', 'plans', 'approval_records',
                    'build_records', 'release_records', 'deployment_records', 'audit_events'
                  )
                  AND NOT has_table_privilege(c.oid,
                      'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
            """))
            if protected != 20 or not conn.scalar(
                text("SELECT row_security_active('public.local_accounts')")
            ):
                raise RuntimeError("Inventory or identity isolation unavailable")
            conn.execute(text("SELECT name FROM mcp_servers WHERE 1=0"))
            conn.execute(text("SELECT digest FROM mcp_grants WHERE 1=0"))
            if not conn.scalar(text("SELECT has_function_privilege('public.mcp_read(text)', 'EXECUTE')")):
                raise RuntimeError("Gateway read function unavailable")
            conn.execute(text("SELECT job_id FROM adapter_checks WHERE 1=0"))
            if not conn.scalar(text("""
                SELECT row_security_active('public.adapter_checks')
                AND has_table_privilege('public.adapter_checks', 'INSERT')
                AND NOT has_table_privilege('public.adapter_checks', 'UPDATE,DELETE,TRUNCATE')
            """)):
                raise RuntimeError("Adapter check isolation unavailable")
            conn.execute(text("SELECT id FROM scanner_trials WHERE 1=0"))
            if not conn.scalar(text("""
                SELECT row_security_active('public.scanner_trials')
                AND has_table_privilege('public.scanner_trials', 'INSERT')
                AND NOT has_table_privilege('public.scanner_trials', 'UPDATE,DELETE,TRUNCATE')
            """)):
                raise RuntimeError("Scanner trial isolation unavailable")
            conn.execute(text("SELECT id FROM review_exercises WHERE 1=0"))
            if not conn.scalar(text("""
                SELECT row_security_active('public.review_exercises')
                AND row_security_active('public.skill_reviews')
                AND has_table_privilege('public.skill_reviews', 'SELECT')
                AND has_table_privilege('public.skill_reviews', 'INSERT')
                AND NOT has_table_privilege('public.skill_reviews', 'UPDATE,DELETE,TRUNCATE')
                AND row_security_active('public.factory_events')
                AND has_table_privilege('public.factory_events', 'SELECT')
                AND has_table_privilege('public.factory_events', 'INSERT')
                AND NOT has_table_privilege('public.factory_events', 'UPDATE,DELETE,TRUNCATE')
                AND has_table_privilege('public.review_exercises', 'INSERT')
                AND NOT has_table_privilege('public.review_exercises', 'UPDATE,DELETE,TRUNCATE')
            """)):
                raise RuntimeError("Lifecycle review isolation unavailable")
            if not conn.scalar(text("SELECT has_function_privilege('public.inventory_read(text,uuid,text,integer)', 'EXECUTE')")):
                raise RuntimeError("Scoped inventory unavailable")
            identity.key("check")
            if identity.mode() != "local":
                federation.config()
            conn.execute(text("SELECT digest FROM identity_sessions WHERE 1=0"))
            conn.execute(text("SELECT id, value FROM app_metadata WHERE 1=0"))
        return {"status": "ready", "database": "reachable_and_initialized"}
    except (
        SQLAlchemyError,
        RuntimeError,
        ValueError,
        KeyError,
        HTTPException,
        OSError,
    ):
        return JSONResponse(
            status_code=503,
            content={
                "status": "not_ready",
                "database": "unavailable_or_not_initialized",
            },
        )
    finally:
        if engine is not None:
            engine.dispose()


app.mount(
    "/",
    StaticFiles(
        directory=Path(__file__).resolve().parents[1] / "frontend" / "out",
        html=True,
        check_dir=False,
    ),
    name="frontend",
)
