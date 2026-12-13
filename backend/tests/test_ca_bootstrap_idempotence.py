"""Property 9 — CA bootstrap idempotence.

Running :func:`app.services.ca_service.bootstrap` when a root CA already exists
yields the *same* root certificate and CA key reference as the first bootstrap
— a second (or third) call never mints a new root, rewrites the key, or creates
a duplicate ``certificate_authorities`` row (R5.4).

Validates: Requirements 5.4

Test setup
----------
Each example uses an isolated, in-memory SQLite database (``StaticPool`` so the
single connection is shared) and a throwaway temp directory for the encrypted
CA key file, driven through a per-example :class:`Settings` whose ``ca_key_path``
points inside that directory. The CA passphrase and name are drawn by Hypothesis
so idempotence is exercised across many configurations, not one fixed setup.

RSA-2048 CA key generation is the dominant cost, so the deadline is disabled and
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
from app.services import ca_service

_TEST_JWT_SECRET = "ca-bootstrap-test-secret"

# CA passphrases: non-empty printable strings (encrypt_private_key refuses an
# empty passphrase). CA names: non-empty printable strings for the root subject.
_passphrases = st.text(
    alphabet=string.ascii_letters + string.digits + "-_!@#", min_size=8, max_size=32
)
_ca_names = st.text(
    alphabet=string.ascii_letters + string.digits + " .-", min_size=1, max_size=40
).filter(lambda s: s.strip() != "")

_PBT = settings(
    max_examples=120,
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


def _make_settings(ca_key_path: str, passphrase: str, ca_name: str) -> Settings:
    return Settings(
        _env_file=None,
        JWT_SECRET=_TEST_JWT_SECRET,
        CA_KEY_PASSPHRASE=passphrase,
        CA_KEY_PATH=ca_key_path,
        CA_NAME=ca_name,
    )


# --- Property 9 --------------------------------------------------------------


@_PBT
@given(passphrase=_passphrases, ca_name=_ca_names, extra_calls=st.integers(0, 3))
def test_bootstrap_is_idempotent(
    passphrase: str, ca_name: str, extra_calls: int
) -> None:
    """Repeated bootstrap preserves the root cert and CA key reference (R5.4).

    The first bootstrap establishes the root; every subsequent call returns an
    equal :class:`BootstrapResult` (same ca id, root cert PEM, key ref), creates
    no new CA row, and leaves the encrypted key file byte-for-byte unchanged.

    Validates: Requirements 5.4
    """
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        settings = _make_settings(key_path, passphrase, ca_name)
        db = _make_session()
        try:
            first = ca_service.bootstrap(db, settings)

            # The key file was written and the DB has exactly one CA row.
            key_bytes_after_first = Path(key_path).read_bytes()
            assert key_bytes_after_first  # non-empty encrypted key
            assert _ca_row_count(db) == 1

            for _ in range(extra_calls):
                again = ca_service.bootstrap(db, settings)
                # Same root identity, by value (R5.4; Property 9).
                assert again == first
                # No duplicate CA rows minted.
                assert _ca_row_count(db) == 1
                # The encrypted CA key file was not rewritten.
                assert Path(key_path).read_bytes() == key_bytes_after_first
        finally:
            db.close()


@_PBT
@given(passphrase=_passphrases, ca_name=_ca_names)
def test_root_pem_accessor_matches_bootstrap(
    passphrase: str, ca_name: str
) -> None:
    """``root_certificate_pem`` returns the bootstrapped root unchanged (R5.3/R5.4).

    Calling the public accessor after bootstrap yields the same PEM and does not
    perturb the root, reinforcing that the accessor is a read, not a re-mint.

    Validates: Requirements 5.4
    """
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        settings = _make_settings(key_path, passphrase, ca_name)
        db = _make_session()
        try:
            first = ca_service.bootstrap(db, settings)
            pem = ca_service.root_certificate_pem(db)
            assert pem == first.root_cert_pem
            assert _ca_row_count(db) == 1
        finally:
            db.close()


def _ca_row_count(db: Session) -> int:
    from app.models.certificate_authority import CertificateAuthority

    return db.query(CertificateAuthority).count()


# --- Unit tests: concrete idempotence examples -------------------------------


def test_bootstrap_twice_returns_same_result() -> None:
    """A concrete double bootstrap returns an identical result (R5.4)."""
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        settings = _make_settings(key_path, "Str0ng-CA-Pass!", "CertificAI Root CA")
        db = _make_session()
        try:
            first = ca_service.bootstrap(db, settings)
            second = ca_service.bootstrap(db, settings)
            assert first == second
            assert first.root_cert_pem.startswith("-----BEGIN CERTIFICATE-----")
            assert first.encrypted_key_ref == key_path
        finally:
            db.close()


def test_bootstrap_creates_ca_true_root() -> None:
    """The bootstrapped root is a self-signed CA with BasicConstraints ca=True."""
    from cryptography import x509

    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        settings = _make_settings(key_path, "Str0ng-CA-Pass!", "CertificAI Root CA")
        db = _make_session()
        try:
            result = ca_service.bootstrap(db, settings)
            cert = x509.load_pem_x509_certificate(
                result.root_cert_pem.encode("ascii")
            )
            # Self-signed: subject == issuer.
            assert cert.subject == cert.issuer
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
            assert bc.critical is True
            assert bc.value.ca is True
        finally:
            db.close()
