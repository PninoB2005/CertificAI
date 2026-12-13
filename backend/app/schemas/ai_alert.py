"""Response schema for the admin AI alerts endpoint (R13.5).

The admin ``GET /api/ai/alerts`` endpoint returns the AI alerts raised for
elevated-risk certificate requests. Each entry exposes the risk level, the
human-readable explanation, and the scored features so the administration AI
page (frontend task 28) can render both the headline risk and its justification.

The ``ai_alerts`` row stores features as a JSON string (``features_json``); this
schema decodes it into a plain mapping for the API so the frontend receives
structured data rather than an opaque string. No private-key material exists on
the alert row, so there is nothing to redact here.
"""

from __future__ import annotations

import json
from datetime import datetime

from pydantic import BaseModel


class AIAlertRead(BaseModel):
    """A single AI alert as returned to an administrator (R13.5)."""

    id: int
    request_id: int
    risk_level: str
    explanation: str
    features: dict[str, float]
    created_at: datetime

    @classmethod
    def from_alert(cls, alert) -> "AIAlertRead":  # noqa: ANN001 - ORM AIAlert
        """Build the view from an ORM ``AIAlert``, decoding ``features_json``.

        ``features_json`` is the JSON-encoded feature mapping persisted at alert
        creation (:func:`app.services.alert_service.maybe_create_alert`). It is
        decoded into a ``dict`` for the response; a malformed or missing value
        degrades to an empty mapping rather than failing the whole listing.
        """
        try:
            features = json.loads(alert.features_json) if alert.features_json else {}
            if not isinstance(features, dict):
                features = {}
        except (ValueError, TypeError):
            features = {}
        return cls(
            id=alert.id,
            request_id=alert.request_id,
            risk_level=alert.risk_level,
            explanation=alert.explanation,
            features=features,
            created_at=alert.created_at,
        )


class AIAlertListResponse(BaseModel):
    """A list of AI alert views for the admin AI page (R13.5)."""

    alerts: list[AIAlertRead]
