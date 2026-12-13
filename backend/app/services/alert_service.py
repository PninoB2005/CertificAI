"""AlertService — AI alert creation on elevated risk (R13.2; Property 27).

This module is the bridge between the AI risk engine
(:mod:`app.services.ai_service`) and the persistence layer. The AI service is
deliberately self-contained — it imports no DB models and never writes a row
(R13.4 "layering rule"). Alert *persistence* therefore cannot live inside
``ai_service``; it lives here, where importing both the AI result type and the
ORM models is allowed. This module imports no crypto / CA / signing layer, so
the AI import boundary stays intact: ``ai_service.py`` remains free of crypto,
and this file merely consumes an already-computed :class:`RiskResult` plus the
``ai_alerts`` / audit models.

Contract (R13.2 / Property 27)
------------------------------
:func:`maybe_create_alert` takes a persisted ``certificate_requests`` id and a
:class:`~app.services.ai_service.RiskResult` and:

* for a ``medium`` or ``high`` risk, creates **exactly one** ``ai_alerts`` row
  carrying that risk level, the scored features (as JSON), and the explanation,
  writes an ``ai_alert_generated`` audit entry, and returns the new row;
* for a ``low`` risk, creates **nothing** (no alert row, no audit) and returns
  ``None``.

The function is a pure consequence of the risk level, which is what Property 27
asserts across arbitrarily constructed risk results.
"""

from __future__ import annotations

import json

from sqlalchemy.orm import Session

from app.models.ai_alert import AIAlert
from app.models.certificate_request import CertificateRequest
from app.services import audit_service
from app.services.ai_service import RISK_HIGH, RISK_MEDIUM, RiskResult

# The risk levels that warrant an alert (R13.2). ``low`` is intentionally absent:
# a low-risk request produces no alert and no audit entry.
ALERT_RISK_LEVELS: frozenset[str] = frozenset({RISK_MEDIUM, RISK_HIGH})


def _features_to_json(features: dict[str, float]) -> str:
    """Serialize the scored feature mapping to a stable JSON string.

    Keys are sorted so the stored representation is deterministic regardless of
    the mapping's insertion order, which keeps the persisted features easy to
    compare in tests and stable for the admin AI page.
    """
    return json.dumps(features, sort_keys=True)


def maybe_create_alert(
    db: Session,
    request_id: int,
    risk_result: RiskResult,
    *,
    user_id: int | None = None,
    commit: bool = True,
) -> AIAlert | None:
    """Create an AI alert for an elevated-risk request, else nothing (R13.2).

    For a ``medium`` or ``high`` ``risk_result.risk_level`` this persists one
    :class:`~app.models.ai_alert.AIAlert` row for ``request_id`` carrying the
    risk level, the scored features (JSON-encoded), and the explanation, and
    writes an ``ai_alert_generated`` audit entry (R13.2). It returns the created
    row. For a ``low`` risk it is a no-op: no alert row and no audit entry are
    written, and it returns ``None``.

    Parameters
    ----------
    db:
        Active session to write through.
    request_id:
        The ``certificate_requests`` id the alert is about.
    risk_result:
        The AI scoring outcome (risk level + features + explanation). Produced by
        :func:`app.services.ai_service.score_request`; this function only reads
        it, never re-scores.
    user_id:
        The user the request belongs to, recorded on the audit entry where
        known. ``None`` for a system/unknown actor (the audit column is
        nullable by design).
    commit:
        When ``True`` (default) the alert and its audit entry are committed and
        the alert refreshed. When ``False`` both are only flushed so a calling
        service (issuance) can bundle them into its own atomic transaction.

    Returns
    -------
    AIAlert | None
        The created alert for an elevated-risk result, or ``None`` for low risk.
    """
    if risk_result.risk_level not in ALERT_RISK_LEVELS:
        return None

    alert = AIAlert(
        request_id=request_id,
        risk_level=risk_result.risk_level,
        features_json=_features_to_json(risk_result.features),
        explanation=risk_result.explanation,
    )
    db.add(alert)

    audit_service.record_event(
        db,
        event_type=audit_service.EVENT_AI_ALERT_GENERATED,
        description=(
            f"AI alert generated for request {request_id}: "
            f"{risk_result.risk_level} risk"
        ),
        result=audit_service.RESULT_SUCCESS,
        user_id=user_id,
        commit=False,
    )

    if commit:
        db.commit()
        db.refresh(alert)
    else:
        db.flush()
    return alert


def list_alerts(
    db: Session,
    *,
    limit: int = 100,
    offset: int = 0,
) -> list[AIAlert]:
    """Return AI alerts, most recent first, for the admin AI page (R13.5).

    Ordered by ``created_at`` descending (ties broken by descending ``id`` so
    alerts written in the same instant keep a stable, insertion-reverse order).
    ``limit`` is clamped to a sane maximum so the admin query can never request
    an unbounded result set; ``offset`` supports simple pagination.
    """
    safe_limit = max(1, min(int(limit), 500))
    safe_offset = max(0, int(offset))
    return list(
        db.query(AIAlert)
        .order_by(AIAlert.created_at.desc(), AIAlert.id.desc())
        .offset(safe_offset)
        .limit(safe_limit)
        .all()
    )
