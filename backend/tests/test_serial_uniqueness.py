"""Property 11 — serial number uniqueness across issuances.

Across any sequence of issuances, every serial number
:func:`app.services.ca_service.issue_certificate` assigns is distinct: no two
issued certificates share a serial, regardless of how many are issued or which
identities and public keys they carry (R6.2).

Validates: Requirements 6.2

Test setup
----------
Each example drives issuance through a single bootstrapped CA over an isolated,
in-memory SQLite database (``StaticPool`` so the one connection is shared) with
a throwaway temp directory for the encrypted CA key. The CA key pair is RSA-2048
and signs every leaf, so to keep ``N`` issuances affordable the *user* keys are
EC-P256 (cheap to generate) and drawn from a small pool generated once at import
time, then reused across issuances — the serial is assigned independently of the
subject key, so reuse does not weaken the property. Identities (name/email) are
drawn by Hypothesis, including repeats, to confirm uniqueness holds even when the
same identity is issued multiple certificates.

RSA-2048 CA signing dominates the cost, so the deadline is disabled and the
``too_slow``/``function_scoped_fixture`` health checks are suppressed; the
property still runs >=100 examples.
"""

from __future__ import annotations

import string
import tempfile
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.models import Base
from app.services import ca_service, crypto_service

_TEST_JWT_SECRET = "serial-uniqueness-test-secret"
_TEST_PASSPHRASE = "Str0ng-CA-Pass!"
_TEST_CA_NAME = "CertificAI Root CA"

# A small pool of pre-generated EC-P256 public keys, reused across issuances so
# each example does not pay for N fresh key generations. Serial assignment is
# independent of the subject public key, so sharing keys across issued certs is
# sound for this property.
_PUBLIC_KEY_POOL = [crypto_service.generate_ec_key().public_key() for _ in range(6)]

# Identity fields: non-empty printable-ish strings. Values may repeat across a
# sequence so the property is exercised when the same identity is re-issued.
_names = st.text(
    alphabet=string.ascii_letters + string.digits + " .-", min_size=1, max_size=40
).filter(lambda s: s.strip() != "")
# Build emails compositionally so every draw is valid (no wasteful filtering):
# <local>@<domain>.<tld>, each part non-empty.
_email_part = st.text(
    alphabet=string.ascii_letters + string.digits + ".-_", min_size=1, max_size=16
).filter(lambda s: s.strip(".-_") != "")
_emails = st.builds(
    lambda local, domain, tld: f"{local}@{domain}.{tld}",
    _email_part,
    _email_part,
    st.sampled_from(["com", "org", "net", "edu", "io"]),
)

_key_indices = st.integers(min_value=0, max_value=len(_PUBLIC_KEY_POOL) - 1)

# One issuance request: (name, email, index into the public-key pool).
_issuances = st.lists(
    st.tuples(_names, _emails, _key_indices),
    min_size=2,
    max_size=20,
)

_PBT = settings(
    max_examples=100,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.data_too_large,
        HealthCheck.function_scoped_fixture,
    ],
)


def _make_session() -> Session:
    """Create a fresh in-memory SQLite session with the full schema."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()


def _make_settings(ca_key_path: str) -> Settings:
    return Settings(
        _env_file=None,
        JWT_SECRET=_TEST_JWT_SECRET,
        CA_KEY_PASSPHRASE=_TEST_PASSPHRASE,
        CA_KEY_PATH=ca_key_path,
        CA_NAME=_TEST_CA_NAME,
    )


# --- Property 11 -------------------------------------------------------------


@_PBT
@given(requests=_issuances)
def test_serial_numbers_are_unique_across_issuances(
    requests: list[tuple[str, str, int]],
) -> None:
    """Every serial assigned over a sequence of issuances is distinct (R6.2).

    For any sequence of ``N`` (2..20) issuances through one CA, the multiset of
    assigned serial numbers contains no duplicates: the ``set`` of serials has
    exactly ``N`` members. Identities and public keys may repeat; the serial is
    still unique per issuance.

    Validates: Requirements 6.2
    """
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        settings = _make_settings(key_path)
        db = _make_session()
        try:
            ca_service.bootstrap(db, settings)

            serials: list[str] = []
            for name, email, key_idx in requests:
                issued = ca_service.issue_certificate(
                    db,
                    identity_name=name,
                    identity_email=email,
                    public_key=_PUBLIC_KEY_POOL[key_idx],
                    settings=settings,
                )
                serials.append(issued.serial_number)

            # No two issuances collided: distinct count == issuance count.
            assert len(set(serials)) == len(serials) == len(requests)
            # Serials are canonical lowercase hex and never zero (RFC 5280).
            for serial in serials:
                assert serial == serial.lower()
                assert int(serial, 16) > 0
        finally:
            db.close()


# --- Unit tests: concrete uniqueness examples --------------------------------


def test_two_issuances_same_identity_get_distinct_serials() -> None:
    """Issuing twice for the *same* identity still yields distinct serials."""
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        settings = _make_settings(key_path)
        db = _make_session()
        try:
            ca_service.bootstrap(db, settings)
            pub = _PUBLIC_KEY_POOL[0]
            first = ca_service.issue_certificate(
                db,
                identity_name="Ada Lovelace",
                identity_email="ada@example.com",
                public_key=pub,
                settings=settings,
            )
            second = ca_service.issue_certificate(
                db,
                identity_name="Ada Lovelace",
                identity_email="ada@example.com",
                public_key=pub,
                settings=settings,
            )
            assert first.serial_number != second.serial_number
        finally:
            db.close()


def test_many_issuances_all_distinct() -> None:
    """A concrete batch of 15 issuances produces 15 distinct serials."""
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        settings = _make_settings(key_path)
        db = _make_session()
        try:
            ca_service.bootstrap(db, settings)
            serials = [
                ca_service.issue_certificate(
                    db,
                    identity_name=f"User {i}",
                    identity_email=f"user{i}@example.com",
                    public_key=_PUBLIC_KEY_POOL[i % len(_PUBLIC_KEY_POOL)],
                    settings=settings,
                ).serial_number
                for i in range(15)
            ]
            assert len(set(serials)) == 15
        finally:
            db.close()
