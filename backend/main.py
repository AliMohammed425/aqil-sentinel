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

from backend import federation, identity

VERSION = "0.2.0-dev"
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("aqil")
app = FastAPI(
    docs_url=None,
    redoc_url=None,
    title="AQIL Sentinel",
    version=VERSION,
    description="Phase 2 identity; no operational security actions.",
)
URL = os.getenv("DATABASE_URL", "")

app.add_middleware(
    TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"]
)
app.include_router(identity.router)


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
    return {"version": VERSION, "phase": 2, "baseline": "2.5", "mode": "development"}


@app.get("/api/v1/status")
def status():
    return {
        "phase_0": "approved",
        "phase_1": "approved",
        "phase_2": "approved",
        "phase_3": "locked",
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
                != "0003_identity"
            ):
                return JSONResponse(status_code=503, content={"status": "not_ready", "database": "schema_mismatch"})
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
