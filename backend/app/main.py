"""FastAPI application entry point.

Routers, middleware, and service wiring are added in later tasks. This module
provides the minimal app factory and a health endpoint so the monorepo can boot.

Centralized request-schema validation (R18.1) is installed here via
:func:`app.core.errors.install_error_handlers`, so every request that violates
its schema is rejected with a uniform 422 before any handler runs.
"""

from fastapi import FastAPI

from fastapi.middleware.cors import CORSMiddleware

from app.core.config import get_settings

from app import __version__
from app.core.errors import install_error_handlers
from app.routers import ai as ai_router
from app.routers import audit as audit_router
from app.routers import auth as auth_router
from app.routers import certificates as certificates_router
from app.routers import dashboard as dashboard_router
from app.routers import me as me_router
from app.routers import signing as signing_router


def create_app() -> FastAPI:
    """Application factory. Later tasks register routers and middleware here."""
    app = FastAPI(
        title="CertificAI API",
        version=__version__,
        description="Academic Certificate Authority API.",
    )
        # CORS: permite solicitudes desde los orígenes configurados.
    settings = get_settings()

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Uniform 422-with-field-detail contract for schema violations (R18.1),
    # applied before any route handler body executes.
    install_error_handlers(app)

    @app.get("/api/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # Admin audit-log query endpoint (R16.3, R16.4), mounted under ``/api`` so
    # the full path is ``/api/audit`` — consistent with every other endpoint
    # (design.md: all REST endpoints live under ``/api``).
    app.include_router(audit_router.router, prefix="/api")

    # Auth and profile endpoints under the ``/api`` prefix (R1, R2, R4).
    app.include_router(auth_router.router, prefix="/api")
    app.include_router(me_router.router, prefix="/api")

    # Certificate lifecycle and public CA endpoints under ``/api`` (R5.3, R6–R10).
    app.include_router(certificates_router.router, prefix="/api")

    # Signing and verification endpoints under ``/api`` (R11, R12).
    app.include_router(signing_router.router, prefix="/api")

    # Admin AI alerts query endpoint under ``/api`` (R13.5) — full path
    # ``/api/ai/alerts``.
    app.include_router(ai_router.router, prefix="/api")

    # Admin and user dashboard aggregation endpoints under ``/api`` (R14, R15) —
    # full paths ``/api/dashboard/admin`` and ``/api/dashboard/me``.
    app.include_router(dashboard_router.router, prefix="/api")

    return app


app = create_app()
