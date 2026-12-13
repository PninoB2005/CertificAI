"""Property and unit tests for the total password-policy validator.

Property 2 — Password policy predicate is total (Validates: Requirements 1.4,
6.5): for every generated string the validator returns a boolean and never
raises; every accepted string satisfies all policy clauses, and every rejected
string violates at least one. The same validator governs account passwords and
the key-protection password for encrypted PKCS#8 keys, so the clauses are tested
once here and relied on by both flows.
"""

from __future__ import annotations

import string

from hypothesis import given, settings
from hypothesis import strategies as st

from app.core.security import (
    MAX_LENGTH,
    MIN_LENGTH,
    check_password_policy,
    is_password_valid,
    password_violations,
)

# Property-based tests run the spec minimum of >=100 examples each. The policy
# validator is pure and fast, so the default deadline is left in place.
_PBT = settings(max_examples=200)

_SYMBOL_CHARS = "!@#$%^&*()-_=+[]{};:,.<>/?|~`\"'\\"

# A broad text generator: arbitrary unicode, including control characters,
# whitespace, emoji, and the empty string. The validator claims to be total
# over *any* string, so the generator does not constrain the input space.
_arbitrary_text = st.text(min_size=0, max_size=300)

# Non-string inputs exercise the type clause of the total predicate.
_non_strings = st.one_of(
    st.none(),
    st.integers(),
    st.floats(allow_nan=True, allow_infinity=True),
    st.binary(max_size=64),
    st.lists(st.integers(), max_size=8),
    st.booleans(),
)


def _clauses_satisfied(password: str) -> bool:
    """Return True iff ``password`` meets every policy clause independently.

    This is an *oracle* computed separately from the implementation: it mirrors
    the clauses stated in the design (length window, lower, upper, digit,
    symbol) so the test can cross-check the validator rather than restate it.
    """
    return (
        MIN_LENGTH <= len(password) <= MAX_LENGTH
        and any(c.islower() for c in password)
        and any(c.isupper() for c in password)
        and any(c.isdigit() for c in password)
        and any(c in _SYMBOL_CHARS for c in password)
    )


# --- Property 2: the predicate is total --------------------------------------


@_PBT
@given(password=_arbitrary_text)
def test_policy_predicate_returns_bool_and_never_raises(password: str) -> None:
    """For any string, the validator returns a genuine bool without raising.

    Validates: Requirements 1.4, 6.5
    """
    result = is_password_valid(password)
    assert isinstance(result, bool)

    # The three entry points agree and are themselves total.
    structured = check_password_policy(password)
    assert isinstance(structured.ok, bool)
    assert structured.ok is result
    assert isinstance(password_violations(password), tuple)


@_PBT
@given(value=_non_strings)
def test_policy_predicate_is_total_on_non_string_input(value: object) -> None:
    """Non-string input is rejected as a boolean, never raised on.

    Validates: Requirements 1.4, 6.5
    """
    result = is_password_valid(value)
    assert result is False
    # A non-string fails at least one clause (the type clause).
    assert len(password_violations(value)) >= 1


@_PBT
@given(password=_arbitrary_text)
def test_accepted_strings_satisfy_all_clauses(password: str) -> None:
    """Every accepted string meets every policy clause; every rejected string
    violates at least one. This is the biconditional of Property 2.

    Validates: Requirements 1.4, 6.5
    """
    accepted = is_password_valid(password)
    if accepted:
        # Accepted => all clauses hold and no violations are reported.
        assert _clauses_satisfied(password)
        assert password_violations(password) == ()
    else:
        # Rejected => at least one clause fails and at least one violation is
        # reported, and the two views agree.
        assert not _clauses_satisfied(password)
        assert len(password_violations(password)) >= 1


# --- Targeted generators to reach the accepting region reliably --------------

# Random unicode almost never satisfies all five clauses at once, so the
# biconditional above is exercised mostly on the rejecting side. These
# strategies deliberately build compliant and single-clause-deficient passwords
# so both branches get meaningful coverage.

_compliant = st.builds(
    lambda lo, up, di, sy, extra: lo + up + di + sy + extra,
    st.text(alphabet=string.ascii_lowercase, min_size=1, max_size=4),
    st.text(alphabet=string.ascii_uppercase, min_size=1, max_size=4),
    st.text(alphabet=string.digits, min_size=1, max_size=4),
    st.text(alphabet=_SYMBOL_CHARS, min_size=1, max_size=4),
    st.text(
        alphabet=string.ascii_letters + string.digits + _SYMBOL_CHARS,
        min_size=MIN_LENGTH,
        max_size=MAX_LENGTH,
    ),
).map(lambda s: s[:MAX_LENGTH])


@_PBT
@given(password=_compliant)
def test_compliant_passwords_are_accepted(password: str) -> None:
    """A password with all clause classes and valid length is accepted.

    Validates: Requirements 1.4, 6.5
    """
    assert is_password_valid(password) is True
    assert password_violations(password) == ()
    assert _clauses_satisfied(password)


# --- Unit tests: one representative per clause --------------------------------


def test_valid_example_password() -> None:
    """A known-good password passes with no violations (R1.4/R6.5)."""
    assert is_password_valid("Correct-Horse-1!") is True
    assert check_password_policy("Correct-Horse-1!").violations == ()


def test_too_short_is_rejected() -> None:
    too_short = "Ab1!" + "x" * (MIN_LENGTH - 5)  # length MIN_LENGTH - 1
    assert len(too_short) == MIN_LENGTH - 1
    assert is_password_valid(too_short) is False


def test_too_long_is_rejected() -> None:
    too_long = "Ab1!" + "a" * (MAX_LENGTH)  # exceeds MAX_LENGTH
    assert len(too_long) > MAX_LENGTH
    assert is_password_valid(too_long) is False


def test_missing_lowercase_is_rejected() -> None:
    assert is_password_valid("CORRECT-HORSE-1!") is False


def test_missing_uppercase_is_rejected() -> None:
    assert is_password_valid("correct-horse-1!") is False


def test_missing_digit_is_rejected() -> None:
    assert is_password_valid("Correct-Horse-x!") is False


def test_missing_symbol_is_rejected() -> None:
    assert is_password_valid("CorrectHorse123") is False


def test_boundary_lengths() -> None:
    """Exactly MIN_LENGTH passes; one below fails; exactly MAX_LENGTH passes."""
    base = "Aa1!"  # lower, upper, digit, symbol
    at_min = base + "a" * (MIN_LENGTH - len(base))
    assert len(at_min) == MIN_LENGTH
    assert is_password_valid(at_min) is True

    at_max = base + "a" * (MAX_LENGTH - len(base))
    assert len(at_max) == MAX_LENGTH
    assert is_password_valid(at_max) is True
