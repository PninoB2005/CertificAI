"""Property and unit tests for input schema rejection (Property 30).

Property 30 — Input schema rejection (Validates: Requirements 18.1): for every
input that violates its request schema, the API rejects it *before any state
change occurs*.

Requirement 18.1 states the system SHALL validate and reject malformed input at
API boundaries using schema validation *before processing*. The project's
centralized mechanism is:

* :class:`app.schemas.base.RequestModel` — a strict base model
  (``extra="forbid"``, whitespace stripped) every request body derives from, so
  "malformed" is decided uniformly; and
* :func:`app.core.errors.install_error_handlers` — turns FastAPI's pre-handler
  ``RequestValidationError`` into a uniform 422-with-field-detail response.

Because FastAPI validates the body against the schema *before* the route
function runs, a schema-violating request must produce a 422 and leave the
mutating handler untouched. This test pins exactly that: a representative
mutating endpoint guarded by a ``RequestModel`` writes to an in-memory store and
increments a spy counter; the property asserts that for malformed bodies the
response is 422 **and** neither the store nor the spy changed.

Real endpoints don't exist yet (they arrive in later tasks), so the test builds
a minimal app wired through the production ``install_error_handlers`` so the same
422 contract and pre-handler ordering are exercised.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import Field

from app.core.errors import install_error_handlers
from app.schemas.base import RequestModel

# >=100 examples per the testing strategy. Each example issues one HTTP request
# through a TestClient; the shared app/state is reset per example (see fixture),
# so the function-scoped-fixture health check is suppressed intentionally.
_PBT = settings(
    max_examples=200,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)


# --- Representative mutating request schema and endpoint ----------------------


class WidgetCreate(RequestModel):
    """A representative mutating request body guarded by the strict base model.

    The field rules stand in for any real create/update schema: a non-empty,
    length-bounded name and a bounded positive quantity. Combined with
    ``RequestModel``'s ``extra="forbid"``, this gives several independent ways a
    body can be "malformed" (missing field, wrong type, out-of-range, unknown
    field), which the generators below exercise.
    """

    name: str = Field(min_length=1, max_length=50)
    quantity: int = Field(ge=1, le=1000)


class _Spy:
    """Tracks whether the mutating path ran and what state it wrote.

    ``calls`` counts handler-body executions; ``store`` holds created widgets.
    Either changing is observable evidence that a state change occurred — the
    exact thing Property 30 forbids for a rejected request.
    """

    def __init__(self) -> None:
        self.calls = 0
        self.store: list[dict[str, Any]] = []

    def reset(self) -> None:
        self.calls = 0
        self.store.clear()


def _build_app(spy: _Spy) -> FastAPI:
    """Build a minimal app with one mutating endpoint, wired like production.

    The endpoint body is the *only* place that mutates state; it runs solely if
    FastAPI's pre-handler validation accepted the body. ``install_error_handlers``
    is the same call ``app.main.create_app`` makes, so the 422 contract and
    ordering under test match production.
    """
    app = FastAPI()
    install_error_handlers(app)

    @app.post("/widgets", status_code=201)
    def create_widget(payload: WidgetCreate) -> dict[str, Any]:
        # If execution reaches here, validation already passed. Record the
        # state change so the test can assert it only happens for valid input.
        spy.calls += 1
        record = {"name": payload.name, "quantity": payload.quantity}
        spy.store.append(record)
        return {"id": len(spy.store), **record}

    return app


@pytest.fixture()
def spy() -> _Spy:
    return _Spy()


@pytest.fixture()
def client(spy: _Spy) -> TestClient:
    return TestClient(_build_app(spy))


# --- Generators ---------------------------------------------------------------

# Restrict valid-name generation to printable, non-space characters so the body
# is unambiguously valid and its round-tripped value is predictable. (Pydantic's
# whitespace stripping and Python's str.strip() disagree on exotic control chars
# like \x1f, which is irrelevant to Property 30 and avoided here.)
_valid_names = st.text(
    alphabet=st.characters(min_codepoint=33, max_codepoint=126),
    min_size=1,
    max_size=50,
)
_valid_quantities = st.integers(min_value=1, max_value=1000)


def _valid_bodies() -> st.SearchStrategy[dict[str, Any]]:
    """Bodies that satisfy ``WidgetCreate`` exactly (no extra keys)."""
    return st.fixed_dictionaries({"name": _valid_names, "quantity": _valid_quantities})


def _invalid_bodies() -> st.SearchStrategy[Any]:
    """Bodies that violate the schema in at least one way.

    Covers the distinct failure modes the strict base model recognizes:
    missing required field, wrong type, out-of-range value, extra/unknown field
    (``extra="forbid"``), empty/whitespace-only name, and non-object JSON. A
    final guard drops any body that happens to be fully valid so the generator
    only yields genuinely malformed input.
    """
    junk = st.recursive(
        st.none()
        | st.booleans()
        | st.integers()
        | st.floats(allow_nan=False, allow_infinity=False)
        | st.text(max_size=20),
        lambda children: st.lists(children, max_size=3)
        | st.dictionaries(st.text(max_size=8), children, max_size=3),
        max_leaves=5,
    )

    missing_field = st.fixed_dictionaries({"name": _valid_names})
    wrong_name_type = st.fixed_dictionaries(
        {"name": st.integers() | st.booleans() | st.none(), "quantity": _valid_quantities}
    )
    wrong_qty_type = st.fixed_dictionaries(
        {"name": _valid_names, "quantity": st.text(max_size=5) | st.none()}
    )
    out_of_range_qty = st.fixed_dictionaries(
        {
            "name": _valid_names,
            "quantity": st.integers(min_value=1001, max_value=10_000)
            | st.integers(max_value=0),
        }
    )
    empty_name = st.fixed_dictionaries(
        {"name": st.sampled_from(["", " ", "   ", "\t", "\n"]), "quantity": _valid_quantities}
    )
    extra_field = st.fixed_dictionaries(
        {
            "name": _valid_names,
            "quantity": _valid_quantities,
            "surprise": junk,
        }
    )
    non_object = st.none() | st.integers() | st.text(max_size=10) | st.lists(junk, max_size=3)

    candidates = st.one_of(
        missing_field,
        wrong_name_type,
        wrong_qty_type,
        out_of_range_qty,
        empty_name,
        extra_field,
        non_object,
        st.dictionaries(st.text(max_size=8), junk, max_size=4),
    )

    def _is_actually_invalid(body: Any) -> bool:
        try:
            WidgetCreate.model_validate(body)
        except Exception:
            return True
        return False

    return candidates.filter(_is_actually_invalid)


# --- Property 30: malformed input is rejected before any state change ---------


@_PBT
@given(body=_invalid_bodies())
def test_invalid_body_is_rejected_before_state_change(
    client: TestClient, spy: _Spy, body: Any
) -> None:
    """For every schema-violating body, the API returns 422 and does not mutate.

    "Before any state change occurs" is asserted by the spy: the handler body
    never ran (``calls == 0``) and the store stayed empty. The 422 carries a
    structured ``errors`` list (the field-detail contract), and never a 201.

    Validates: Requirements 18.1
    """
    spy.reset()
    response = client.post("/widgets", json=body)

    # Rejected at the boundary with the uniform validation status.
    assert response.status_code == 422, (body, response.text)
    # Never silently created.
    assert response.status_code != 201

    # Field-detail contract (R18.1): a structured, non-empty errors list.
    payload = response.json()
    assert payload["detail"] == "Request validation failed"
    assert isinstance(payload["errors"], list) and payload["errors"]
    assert all({"field", "message", "type"} <= err.keys() for err in payload["errors"])

    # The core of Property 30: no state change happened.
    assert spy.calls == 0
    assert spy.store == []


@_PBT
@given(body=_valid_bodies())
def test_valid_body_reaches_handler_and_mutates_once(
    client: TestClient, spy: _Spy, body: dict[str, Any]
) -> None:
    """Sanity companion: a schema-valid body is accepted and mutates exactly once.

    This guards against a vacuous version of Property 30 where *everything* is
    rejected (which would trivially satisfy "no state change for malformed
    input"). A valid body must pass the boundary, run the handler exactly once,
    and create exactly one record.

    Validates: Requirements 18.1
    """
    spy.reset()
    response = client.post("/widgets", json=body)

    assert response.status_code == 201, (body, response.text)
    assert spy.calls == 1
    assert len(spy.store) == 1
    # Names are drawn from printable, non-space characters, so the stored value
    # round-trips unchanged through Pydantic's whitespace stripping.
    assert spy.store[0]["name"] == body["name"]
    assert spy.store[0]["quantity"] == body["quantity"]


# --- Unit tests: concrete representative failure modes ------------------------


def test_unknown_field_is_forbidden(client: TestClient, spy: _Spy) -> None:
    """An unexpected field is rejected (extra='forbid') with no mutation (R18.1)."""
    response = client.post(
        "/widgets", json={"name": "ok", "quantity": 3, "injected": True}
    )
    assert response.status_code == 422
    assert spy.calls == 0 and spy.store == []


def test_missing_required_field_is_rejected(client: TestClient, spy: _Spy) -> None:
    """A missing required field is rejected before processing (R18.1)."""
    response = client.post("/widgets", json={"quantity": 3})
    assert response.status_code == 422
    assert spy.calls == 0 and spy.store == []


def test_out_of_range_value_is_rejected(client: TestClient, spy: _Spy) -> None:
    """An out-of-range quantity is rejected before processing (R18.1)."""
    response = client.post("/widgets", json={"name": "ok", "quantity": 0})
    assert response.status_code == 422
    assert spy.calls == 0 and spy.store == []


def test_whitespace_only_name_is_rejected(client: TestClient, spy: _Spy) -> None:
    """Whitespace is stripped, so a blank name fails min_length (R18.1)."""
    response = client.post("/widgets", json={"name": "   ", "quantity": 3})
    assert response.status_code == 422
    assert spy.calls == 0 and spy.store == []


def test_valid_request_example_creates_record(client: TestClient, spy: _Spy) -> None:
    """A concrete valid request passes and mutates exactly once (R18.1)."""
    response = client.post("/widgets", json={"name": "widget-a", "quantity": 7})
    assert response.status_code == 201
    assert response.json() == {"id": 1, "name": "widget-a", "quantity": 7}
    assert spy.calls == 1
    assert spy.store == [{"name": "widget-a", "quantity": 7}]
