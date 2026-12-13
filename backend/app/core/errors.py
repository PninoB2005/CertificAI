"""Centralized API error handling.

This module owns the HTTP half of the input-validation guarantee (R18.1): a
request whose body/params violate their schema is turned into a uniform
``HTTP 422`` response carrying per-field detail, and — crucially — this happens
*before* the matched route function runs, so no service call or database write
occurs for a malformed request (Property 30).

FastAPI already validates request models against their Pydantic schemas before
invoking the handler and raises :class:`fastapi.exceptions.RequestValidationError`
on failure. By default that produces a 422, but the body shape is FastAPI's own.
Registering :func:`validation_exception_handler` gives the whole API a single,
predictable 422 contract:

```json
{
  "detail": "Request validation failed",
  "errors": [
    {"field": "body.email", "message": "value is not a valid email address",
     "type": "value_error"}
  ]
}
```

``install_error_handlers(app)`` wires this up; :func:`app.main.create_app` calls it.
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

# The HTTP status for a schema-validation failure (R18.1). Spelled as the literal
# 422 rather than a framework constant whose name has churned across Starlette
# versions ("UNPROCESSABLE_ENTITY" -> "UNPROCESSABLE_CONTENT"); the code is stable.
_HTTP_422_UNPROCESSABLE = 422


def _format_errors(raw_errors: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Reduce Pydantic/FastAPI error records to a stable, client-safe shape.

    Each raw error carries a ``loc`` tuple (e.g. ``("body", "email")``), a
    human-readable ``msg``, and a machine ``type``. We join ``loc`` into a dotted
    path and drop everything else (notably ``input`` and ``ctx``) so the response
    never echoes back raw submitted values — avoiding leaking secrets or oversized
    payloads to the client (aligns with R18.3's "never echo secrets").
    """
    formatted: list[dict[str, str]] = []
    for err in raw_errors:
        location = err.get("loc", ())
        field = ".".join(str(part) for part in location) if location else "<root>"
        formatted.append(
            {
                "field": field,
                "message": str(err.get("msg", "invalid input")),
                "type": str(err.get("type", "value_error")),
            }
        )
    return formatted


async def validation_exception_handler(
    _request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Return 422 with field detail for any request-schema violation (R18.1).

    Raised by FastAPI *before* the route handler runs, so returning here
    guarantees no handler/service/DB code executed for the rejected request
    (Property 30).
    """
    return JSONResponse(
        status_code=_HTTP_422_UNPROCESSABLE,
        content={
            "detail": "Request validation failed",
            "errors": _format_errors(exc.errors()),
        },
    )


def install_error_handlers(app: FastAPI) -> None:
    """Register the centralized exception handlers on ``app``.

    Keeping registration in one function means every app instance (production and
    the test apps that guard mutating endpoints) gets the identical 422 contract,
    so the validation guarantee is not something each router re-implements.
    """
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
