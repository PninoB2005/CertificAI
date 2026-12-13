"""Property 15 — History ordering non-increasing by timestamp.

For every set of certificate events, the history output is sorted by timestamp
in non-increasing (reverse-chronological) order (R9.1).

Validates: Requirements 9.1

These tests exercise the pure
:func:`app.services.certificate_service.order_events_desc` directly — no
database or FastAPI involved — so the ordering rule is validated at its source.
The database-backed ``history`` accessor returns ``order_events_desc(...)``, so
pinning the sort here pins the ordering everywhere the feed is reported.

Beyond "sorted non-increasing", the sort must also be a *permutation* of its
input (no event dropped, duplicated, or invented) and *stable* (events sharing a
timestamp keep their input order). All three are asserted below.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from hypothesis import given, settings
from hypothesis import strategies as st

from app.services.certificate_service import (
    EVENT_ISSUED,
    EVENT_REQUESTED,
    EVENT_REVOKED,
    CertificateEvent,
    order_events_desc,
)

# >=100 examples per the testing strategy. ``order_events_desc`` is pure and
# cheap, so a generous count is effectively free; the deadline is disabled to
# avoid flakiness under a loaded scheduler.
_PBT = settings(max_examples=250, deadline=None)

_EVENT_TYPES = (EVENT_REQUESTED, EVENT_ISSUED, EVENT_REVOKED)

# Timestamps drawn from a deliberately narrow pool of distinct values so that
# random lists frequently contain *duplicate* timestamps — the case that makes
# the "non-increasing" (as opposed to "strictly decreasing") and stability
# requirements meaningful. All timestamps are UTC-aware here; mixed naive/aware
# ordering gets its own dedicated test below.
_POOL = [datetime(2024, 1, 1, 12, 0, 0, tzinfo=timezone.utc)]
for _i in range(1, 6):
    _POOL.append(_POOL[0].replace(day=1 + _i))

_timestamps = st.sampled_from(_POOL)


def _event(timestamp: datetime, tag: int) -> CertificateEvent:
    """Build a uniquely identifiable event at ``timestamp``.

    ``tag`` is folded into the description so two events with equal timestamps
    are still distinguishable, letting the stability assertion detect any
    reordering among equal-timestamp events.
    """
    event_type = _EVENT_TYPES[tag % len(_EVENT_TYPES)]
    return CertificateEvent(
        event_type=event_type,
        timestamp=timestamp,
        description=f"event-{tag}",
        serial_number=f"serial-{tag}",
    )


@st.composite
def _event_lists(draw: st.DrawFn) -> list[CertificateEvent]:
    """Generate a list of events, each tagged with a unique ``tag`` index.

    Tags are the event's position in the generated list, so every event is
    unique even when timestamps collide. This is what lets us check that equal
    timestamps keep their relative input order.
    """
    stamps = draw(st.lists(_timestamps, min_size=0, max_size=12))
    return [_event(ts, tag) for tag, ts in enumerate(stamps)]


def _key(event: CertificateEvent) -> datetime:
    """UTC-normalised sort key, mirroring the service's comparison."""
    ts = event.timestamp
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)


# --- Property 15: sorted non-increasing, a permutation, and stable -----------


@_PBT
@given(events=_event_lists())
def test_history_ordering_non_increasing(
    events: list[CertificateEvent],
) -> None:
    """``order_events_desc`` returns a non-increasing, stable permutation.

    Three properties at once, over arbitrary event lists with frequent
    duplicate timestamps:

    * **Non-increasing** — each timestamp is ``>=`` the next.
    * **Permutation** — the output is a rearrangement of the input (identical
      multiset of events); nothing is dropped, duplicated, or invented.
    * **Stable** — events sharing a timestamp preserve their input order.

    Validates: Requirements 9.1
    """
    result = order_events_desc(events)

    # Non-increasing by timestamp.
    keys = [_key(e) for e in result]
    assert all(a >= b for a, b in zip(keys, keys[1:]))

    # Permutation: same multiset of events as the input.
    assert Counter(events) == Counter(result)
    assert len(result) == len(events)

    # Stability: within any run of equal timestamps, input order is preserved.
    # Since ``_event`` tags events by their input index, the original index of
    # each event in an equal-timestamp group must be ascending.
    original_index = {id(e): i for i, e in enumerate(events)}
    for i in range(1, len(result)):
        if keys[i] == keys[i - 1]:
            assert original_index[id(result[i - 1])] < original_index[id(result[i])]


# --- Property 15: idempotence of the ordering --------------------------------


@_PBT
@given(events=_event_lists())
def test_history_ordering_idempotent(
    events: list[CertificateEvent],
) -> None:
    """Re-ordering an already-ordered list changes nothing.

    A correct, stable, total order is idempotent: ``order_events_desc`` applied
    twice equals applying it once.

    Validates: Requirements 9.1
    """
    once = order_events_desc(events)
    twice = order_events_desc(once)
    assert once == twice


# --- Totality over mixed naive/aware timestamps ------------------------------


@_PBT
@given(
    stamps=st.lists(
        st.tuples(st.sampled_from(_POOL), st.booleans()),
        min_size=0,
        max_size=12,
    )
)
def test_history_ordering_mixed_tz_awareness(
    stamps: list[tuple[datetime, bool]],
) -> None:
    """Ordering is total and consistent across naive/aware timestamp mixes.

    Naive timestamps are treated as UTC, so the result orders non-increasing on
    the UTC-normalised key regardless of which events carried a tzinfo; the
    function never raises the naive/aware comparison ``TypeError``.

    Validates: Requirements 9.1
    """
    events = [
        _event(ts if aware else ts.replace(tzinfo=None), tag)
        for tag, (ts, aware) in enumerate(stamps)
    ]

    result = order_events_desc(events)

    keys = [_key(e) for e in result]
    assert all(a >= b for a, b in zip(keys, keys[1:]))
    assert Counter(events) == Counter(result)


# --- Unit tests: concrete ordering examples ----------------------------------


def _at(day: int, tag: int) -> CertificateEvent:
    return _event(datetime(2024, 1, day, tzinfo=timezone.utc), tag)


def test_empty_list_orders_to_empty() -> None:
    """An empty history orders to an empty list (R9.1)."""
    assert order_events_desc([]) == []


def test_single_event_unchanged() -> None:
    """A one-event history is returned unchanged (R9.1)."""
    e = _at(5, 0)
    assert order_events_desc([e]) == [e]


def test_newest_first_ordering() -> None:
    """Events are returned newest-timestamp first (R9.1)."""
    old = _at(1, 0)
    mid = _at(5, 1)
    new = _at(9, 2)
    assert order_events_desc([old, new, mid]) == [new, mid, old]


def test_equal_timestamps_keep_input_order() -> None:
    """Events with identical timestamps keep their input order (stability)."""
    first = _at(3, 0)
    second = _at(3, 1)
    third = _at(3, 2)
    assert order_events_desc([first, second, third]) == [first, second, third]


def test_original_list_not_mutated() -> None:
    """``order_events_desc`` returns a new list, leaving its input intact."""
    old = _at(1, 0)
    new = _at(9, 1)
    source = [old, new]
    order_events_desc(source)
    assert source == [old, new]
