"""FastAPI application factory for JYXIA Institutional Foundation (0.2.0)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import Engine

from app.api.router import api_router
from app.core.config import Settings, load_settings
from app.core.constants import CSRF_HEADER_NAME, IDEMPOTENCY_KEY_HEADER_NAME
from app.core.logging import configure_logging, redact_sensitive_text
from app.core.oidc import (
    OidcNotConfiguredError,
    OidcProviderAdapter,
    OidcProviderUnavailableError,
    StandardOidcProviderAdapter,
)
from app.core.rate_limit import RateLimitExceededError, SlidingWindowRateLimiter
from app.core.rbac import AuthenticationRequiredError, AuthorizationDeniedError
from app.db.session import create_db_engine, create_session_factory
from app.services.storage import DocumentStoragePort, build_default_storage

_REPO_ROOT = Path(__file__).resolve().parents[2]
_INSTITUTIONAL_FRONTEND_DIR = _REPO_ROOT / "frontend" / "institutional"
_PUBLIC_FRONTEND_DIR = _REPO_ROOT / "frontend" / "public"

_INSTITUTIONAL_UI_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "worker-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' blob: data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)

_INSTITUTIONAL_ASSET_ALLOWLIST: dict[str, tuple[Path, str]] = {
    "index.html": (_INSTITUTIONAL_FRONTEND_DIR / "index.html", "text/html; charset=utf-8"),
    "institutional.css": (
        _INSTITUTIONAL_FRONTEND_DIR / "institutional.css",
        "text/css; charset=utf-8",
    ),
    "institutional-core.mjs": (
        _INSTITUTIONAL_FRONTEND_DIR / "institutional-core.mjs",
        "text/javascript; charset=utf-8",
    ),
    "institutional-ui.mjs": (
        _INSTITUTIONAL_FRONTEND_DIR / "institutional-ui.mjs",
        "text/javascript; charset=utf-8",
    ),
    "assets/favicon.svg": (
        _PUBLIC_FRONTEND_DIR / "assets" / "favicon.svg",
        "image/svg+xml",
    ),
    "vendor/pdf.min.mjs": (
        _PUBLIC_FRONTEND_DIR / "vendor" / "pdf.min.mjs",
        "text/javascript; charset=utf-8",
    ),
    "vendor/pdf.worker.min.mjs": (
        _PUBLIC_FRONTEND_DIR / "vendor" / "pdf.worker.min.mjs",
        "text/javascript; charset=utf-8",
    ),
    "vendor/PDFJS-LICENSE.txt": (
        _PUBLIC_FRONTEND_DIR / "vendor" / "PDFJS-LICENSE.txt",
        "text/plain; charset=utf-8",
    ),
}

_BODY_LIMIT_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH"})


class _RequestBodyTooLargeError(Exception):
    """Internal sentinel raised when a non-multipart request body exceeds max_json_body_bytes."""


class _SecurityHeadersAndBodyLimitMiddleware:
    """Pure ASGI middleware applying global HTTP security headers and non-multipart body ceilings."""

    def __init__(self, app: Any, *, settings: Settings) -> None:
        self._app = app
        self._settings = settings
        self._max_json_body_bytes = settings.max_json_body_bytes
        self._force_hsts = settings.env in {"production", "staging"} or settings.app_base_url.startswith(
            "https://"
        )

    def _inject_headers(
        self,
        raw_headers: list[tuple[bytes, bytes]],
        *,
        path: str,
        is_https: bool,
    ) -> list[tuple[bytes, bytes]]:
        existing = {k.lower() for k, _ in raw_headers}
        updated = list(raw_headers)
        defaults: list[tuple[bytes, bytes]] = [
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"no-referrer"),
            (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
        ]
        if self._force_hsts or is_https:
            defaults.append(
                (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
            )
        if path.startswith("/api/") and b"cache-control" not in existing:
            defaults.append((b"cache-control", b"no-store"))
        for key, val in defaults:
            if key not in existing:
                updated.append((key, val))
                existing.add(key)
        return updated

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", ""))
        is_https = str(scope.get("scheme", "http")).lower() == "https"
        req_headers = {
            k.lower(): v.decode("latin-1", errors="ignore")
            for k, v in scope.get("headers", ())
        }
        content_type = req_headers.get(b"content-type", "").lower()
        is_multipart = content_type.startswith("multipart/form-data")

        async def _send_with_security_headers(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                message["headers"] = self._inject_headers(
                    list(message.get("headers", ())),
                    path=path,
                    is_https=is_https,
                )
            await send(message)

        if method in _BODY_LIMIT_METHODS and not is_multipart:
            raw_cl = req_headers.get(b"content-length", "").strip()
            if raw_cl:
                try:
                    if int(raw_cl) > self._max_json_body_bytes:
                        resp = JSONResponse(
                            status_code=413,
                            content={
                                "detail": (
                                    f"Request body exceeds maximum allowed size "
                                    f"({self._max_json_body_bytes} bytes)."
                                )
                            },
                            headers={"Cache-Control": "no-store"},
                        )
                        await resp(scope, receive, _send_with_security_headers)
                        return
                except ValueError:
                    pass

            seen_bytes = 0

            async def _bounded_receive() -> dict[str, Any]:
                nonlocal seen_bytes
                message = await receive()
                if message.get("type") == "http.request":
                    body = message.get("body", b"")
                    if body:
                        seen_bytes += len(body)
                        if seen_bytes > self._max_json_body_bytes:
                            raise _RequestBodyTooLargeError()
                return message

            try:
                await self._app(scope, _bounded_receive, _send_with_security_headers)
            except _RequestBodyTooLargeError:
                resp = JSONResponse(
                    status_code=413,
                    content={
                        "detail": (
                            f"Request body exceeds maximum allowed size "
                            f"({self._max_json_body_bytes} bytes)."
                        )
                    },
                    headers={"Cache-Control": "no-store"},
                )
                await resp(scope, receive, _send_with_security_headers)
            return

        await self._app(scope, receive, _send_with_security_headers)


def create_app(
    settings: Settings | None = None,
    *,
    engine: Engine | None = None,
    auth_engine: Engine | None = None,
    oidc_adapter: OidcProviderAdapter | None = None,
    storage: DocumentStoragePort | None = None,
) -> FastAPI:
    """Instantiate configured FastAPI app with OIDC/RBAC security and sanitized errors."""
    resolved_settings = settings if settings is not None else load_settings(strict_database=False)
    logger = configure_logging(resolved_settings.log_level)

    owns_engine = False
    resolved_engine = engine
    if resolved_engine is None and resolved_settings.database_url:
        resolved_engine = create_db_engine(resolved_settings.database_url)
        owns_engine = True

    owns_auth_engine = False
    resolved_auth_engine = auth_engine
    if resolved_auth_engine is None and resolved_settings.auth_database_url:
        resolved_auth_engine = create_db_engine(resolved_settings.auth_database_url)
        owns_auth_engine = True
    elif resolved_auth_engine is None:
        resolved_auth_engine = resolved_engine

    owns_oidc = oidc_adapter is None
    resolved_oidc: OidcProviderAdapter = (
        oidc_adapter
        if oidc_adapter is not None
        else StandardOidcProviderAdapter(resolved_settings)
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if owns_oidc and isinstance(resolved_oidc, StandardOidcProviderAdapter):
                resolved_oidc.close()
            if owns_auth_engine and getattr(app.state, "auth_engine", None) is not None:
                app.state.auth_engine.dispose()
            if owns_engine and getattr(app.state, "engine", None) is not None:
                app.state.engine.dispose()

    disable_docs = resolved_settings.env in {"production", "staging"}
    application = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        docs_url=None if disable_docs else "/docs",
        openapi_url=None if disable_docs else "/openapi.json",
        redoc_url=None,
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings
    application.state.engine = resolved_engine
    application.state.auth_engine = resolved_auth_engine
    application.state.oidc_adapter = resolved_oidc
    application.state.storage = (
        storage if storage is not None else build_default_storage(resolved_settings)
    )
    application.state.session_factory = (
        create_session_factory(resolved_engine) if resolved_engine is not None else None
    )
    application.state.auth_session_factory = (
        create_session_factory(resolved_auth_engine)
        if resolved_auth_engine is not None
        else None
    )
    application.state.auth_rate_limiter = SlidingWindowRateLimiter(
        max_requests=resolved_settings.auth_rate_limit_max_requests,
        window_seconds=resolved_settings.auth_rate_limit_window_seconds,
    )

    application.add_middleware(
        _SecurityHeadersAndBodyLimitMiddleware,
        settings=resolved_settings,
    )

    if resolved_settings.cors_allowed_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=list(resolved_settings.cors_allowed_origins),
            allow_credentials=True,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=[
                "Content-Type",
                CSRF_HEADER_NAME,
                "X-Request-ID",
                IDEMPOTENCY_KEY_HEADER_NAME,
            ],
        )

    @application.exception_handler(RateLimitExceededError)
    async def _rate_limit_handler(
        _request: Request, exc: RateLimitExceededError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=429,
            content={"detail": redact_sensitive_text(str(exc))},
            headers={
                "Cache-Control": "no-store",
                "Retry-After": str(exc.retry_after_seconds),
            },
        )

    @application.exception_handler(RequestValidationError)
    async def _request_validation_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        sanitized_errors = [
            {
                "loc": list(err.get("loc", ())),
                "msg": redact_sensitive_text(str(err.get("msg", "Validation error"))),
                "type": str(err.get("type", "value_error")),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={"detail": sanitized_errors},
            headers={"Cache-Control": "no-store"},
        )

    @application.exception_handler(AuthenticationRequiredError)
    async def _auth_required_handler(
        _request: Request, exc: AuthenticationRequiredError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=401,
            content={"detail": redact_sensitive_text(str(exc))},
            headers={"Cache-Control": "no-store"},
        )

    @application.exception_handler(AuthorizationDeniedError)
    async def _authz_denied_handler(
        _request: Request, exc: AuthorizationDeniedError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=403,
            content={"detail": redact_sensitive_text(str(exc))},
            headers={"Cache-Control": "no-store"},
        )

    @application.exception_handler(OidcNotConfiguredError)
    @application.exception_handler(OidcProviderUnavailableError)
    async def _oidc_unavailable_handler(
        _request: Request, exc: Exception
    ) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content={"detail": redact_sensitive_text(str(exc))},
            headers={"Cache-Control": "no-store"},
        )

    @application.exception_handler(HTTPException)
    async def _http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": redact_sensitive_text(str(exc.detail))},
            headers={"Cache-Control": "no-store"},
        )

    @application.exception_handler(Exception)
    async def _unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled backend exception type=%s.", type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error."},
            headers={"Cache-Control": "no-store"},
        )

    def _serve_institutional_asset(asset_key: str) -> FileResponse:
        target = _INSTITUTIONAL_ASSET_ALLOWLIST.get(asset_key)
        if target is None:
            raise HTTPException(status_code=404, detail="Institutional UI asset not found.")
        file_path, media_type = target
        if not file_path.is_file():
            raise HTTPException(status_code=404, detail="Institutional UI asset not found.")
        return FileResponse(
            path=str(file_path),
            media_type=media_type,
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": _INSTITUTIONAL_UI_CSP,
            },
        )

    @application.get("/institutional", include_in_schema=False)
    @application.get("/institutional/", include_in_schema=False)
    def get_institutional_index() -> FileResponse:
        return _serve_institutional_asset("index.html")

    @application.get("/institutional/{asset_path:path}", include_in_schema=False)
    def get_institutional_asset(asset_path: str) -> FileResponse:
        cleaned = asset_path.strip().lstrip("/")
        if not cleaned or cleaned == "index.html":
            return _serve_institutional_asset("index.html")
        return _serve_institutional_asset(cleaned)

    application.include_router(api_router)
    return application


app = create_app()
