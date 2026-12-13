"""Tests for the environment-backed Settings module (R18.3)."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from app.core.config import Settings, get_settings

# Minimum environment required to construct Settings (secret fields have no default).
_REQUIRED_ENV = {
    "JWT_SECRET": "unit-test-secret",
    "CA_KEY_PASSPHRASE": "unit-test-passphrase",
}


def _settings(**overrides: str) -> Settings:
    return Settings(_env_file=None, **{**_REQUIRED_ENV, **overrides})


def test_defaults_applied_when_only_secrets_provided() -> None:
    s = _settings()
    assert s.jwt_algorithm == "HS256"
    assert s.jwt_expire_minutes == 60
    assert s.max_upload_bytes == 10 * 1024 * 1024
    assert s.allowed_content_types == ["application/pdf"]
    assert s.ai_burst_threshold == 5
    assert s.ai_burst_window_minutes == 10
    assert s.cors_origins == ["http://localhost:5173"]


def test_secret_fields_are_required() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None)  # type: ignore[call-arg]


def test_env_overrides_are_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JWT_SECRET", "env-secret")
    monkeypatch.setenv("CA_KEY_PASSPHRASE", "env-pass")
    monkeypatch.setenv("JWT_EXPIRE_MINUTES", "15")
    monkeypatch.setenv("CA_NAME", "Custom Root CA")
    s = Settings(_env_file=None)
    assert s.jwt_secret == "env-secret"
    assert s.ca_key_passphrase == "env-pass"
    assert s.jwt_expire_minutes == 15
    assert s.ca_name == "Custom Root CA"


def test_csv_string_parses_into_list() -> None:
    s = _settings(
        allowed_content_types="application/pdf, image/png ,text/plain",
        cors_origins="http://a.test,http://b.test",
    )
    assert s.allowed_content_types == ["application/pdf", "image/png", "text/plain"]
    assert s.cors_origins == ["http://a.test", "http://b.test"]


def test_non_positive_numeric_values_rejected() -> None:
    with pytest.raises(ValidationError):
        _settings(max_upload_bytes="0")
    with pytest.raises(ValidationError):
        _settings(jwt_expire_minutes="-1")
    with pytest.raises(ValidationError):
        _settings(ai_burst_threshold="0")


def test_get_settings_is_cached() -> None:
    get_settings.cache_clear()
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setenv("JWT_SECRET", "cached-secret")
    monkeypatch.setenv("CA_KEY_PASSPHRASE", "cached-pass")
    try:
        first = get_settings()
        second = get_settings()
        assert first is second
    finally:
        monkeypatch.undo()
        get_settings.cache_clear()


@given(
    tokens=st.lists(
        st.text(alphabet=st.characters(blacklist_characters=","), min_size=1).map(
            str.strip
        ),
        min_size=1,
        max_size=6,
    ).filter(lambda xs: all(x for x in xs))
)
def test_csv_parsing_round_trips_non_empty_tokens(tokens: list[str]) -> None:
    """Joining tokens with commas and re-splitting yields the same trimmed tokens.

    Validates: Requirements 18.3 (list-valued config read from the environment).
    """
    csv = ",".join(tokens)
    s = _settings(allowed_content_types=csv)
    assert s.allowed_content_types == [t.strip() for t in tokens]
