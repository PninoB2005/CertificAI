"""Property 16 — Revocation effect and idempotence.

For every certificate, after one or more revocation calls its serial appears
*exactly once* in the CRL and its computed status is ``"revoked"`` (R10.1,
R10.5). Revocation is therefore both **effective** (one call flips the status)
and **idempotent** (any number of further calls neither duplicate the CRL entry
nor change the outcome).

Validates: Requirements 10.1, 10.5

Test setup
----------
Each example builds a fresh in-memory SQLite database (``StaticPool`` so the one
connection is shared across sessions) and bootstraps a real CA against a
throwaway temp directory for the encrypted CA key. A single user and a real
CA-issued certificate are created, then Hypothesis drives ``N >= 1`` revocation
attempts — a mix of owner- and admin-initiated calls — and the invariant is
checked after each.

Key-pair generation (RSA-2048 especially) dominates runtime, so a small
module-level pool of pre-generated EC public keys is reused across examples;
Hypothesis only chooses *which* pooled key backs the certificate and *how many*
revocations to attempt. The deadline is disabled and the slow /
function-scoped-fixture health checks are suppressed; the property still runs
>=100 examples.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.models import Base
from app.models.certificate import Certificate
from app.models.certificate_authority import CertificateAuthority
from app.models.revoked_certificate import RevokedCertificate
from app.models.role import Role
from app.models.user import User
from app.services import ca_service, certificate_service, crypto_service
from app.services.certificate_service import (
    STATUS_REVOKED,
    RevocationError,
    revoke_certificate,
    status_of,
)

_TEST_JWT_SECRET = "revocation-prop16-test-secret"
_CA_NAME = "CertificAI Root CA"
_CA_PASSPHRASE = "Str0ng-CA-Pass!"


# --- Pre-generated user public-key pool (keep issuance fast) -----------------
def _build_public_key_pool() -> list[crypto_service.SupportedPublicKey]:
    """A small fixed pool of public keys; EC keeps generation cheap."""
    keys: list[crypto_service.SupportedPublicKey] = []
    for _ in range(4):
        keys.append(crypto_service.generate_ec_key().public_key())
    keys.append(crypto_service.generate_rsa_key().public_key())
    return keys


_PUBLIC_KEY_POOL = _build_public_key_pool()
_key_indexes = st.integers(min_value=0, max_value=len(_PUBLIC_KEY_POOL) - 1)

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


def _make_settings(ca_key_path: str) -> Settings:
    return Settings(
        _env_file=None,
        JWT_SECRET=_TEST_JWT_SECRET,
        CA_KEY_PASSPHRASE=_CA_PASSPHRASE,
        CA_KEY_PATH=ca_key_path,
        CA_NAME=_CA_NAME,
    )


def _seed_user(db: Session, *, email: str, role_name: str) -> User:
    """Create (or reuse) a role and a user with that role."""
    role = db.query(Role).filter(Role.name == role_name).first()
    if role is None:
        role = Role(name=role_name)
        db.add(role)
        db.flush()
    user = User(
        email=email,
        name="Holder",
        password_hash="x",
        role_id=role.id,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _seed_certificate(
    db: Session,
    *,
    owner: User,
    public_key: crypto_service.SupportedPublicKey,
    settings: Settings,
) -> Certificate:
    """Bootstrap the CA, issue a real cert for ``owner``, and persist the row."""
    ca_service.bootstrap(db, settings)
    ca_row = db.query(CertificateAuthority).first()
    assert ca_row is not None

    issued = ca_service.issue_certificate(
        db,
        identity_name=owner.name,
        identity_email=owner.email,
        public_key=public_key,
        settings=settings,
    )
    cert = Certificate(
        user_id=owner.id,
        ca_id=ca_row.id,
        serial_number=issued.serial_number,
        subject=issued.subject,
        issuer=issued.issuer,
        public_key_pem=crypto_service.public_key_to_pem(public_key).decode("ascii"),
        cert_pem=issued.cert_pem,
        signature_algorithm=issued.signature_algorithm,
        issued_at=issued.issued_at,
        expires_at=issued.expires_at,
    )
    db.add(cert)
    db.commit()
    db.refresh(cert)
    return cert


def _crl_count(db: Session, serial_number: str) -> int:
    """How many CRL rows carry ``serial_number`` (must never exceed 1)."""
    return (
        db.query(RevokedCertificate)
        .filter(RevokedCertificate.serial_number == serial_number)
        .count()
    )


# --- Property 16 -------------------------------------------------------------


@_PBT
@given(
    key_index=_key_indexes,
    num_revocations=st.integers(min_value=1, max_value=6),
    revoker_roles=st.lists(
        st.sampled_from(["owner", "admin"]), min_size=1, max_size=6
    ),
)
def test_revocation_effect_and_idempotence(
    key_index: int, num_revocations: int, revoker_roles: list[str]
) -> None:
    """After N>=1 revocations the serial is in the CRL once and status is revoked.

    Issues a certificate, then performs ``num_revocations`` revocation calls
    (each by either the owner or an admin, per ``revoker_roles``). After *every*
    call the certificate's serial appears exactly once in the CRL and its status
    is ``"revoked"``; exactly the first call reports ``newly_revoked=True`` and
    all later calls report ``newly_revoked=False`` (idempotent, R10.5) while
    preserving the original revocation timestamp.

    Validates: Requirements 10.1, 10.5
    """
    public_key = _PUBLIC_KEY_POOL[key_index]
    with tempfile.TemporaryDirectory() as tmp:
        settings = _make_settings(str(Path(tmp) / "ca_key.pem"))
        db = _make_session()
        try:
            owner = _seed_user(db, email="owner@example.example", role_name="user")
            admin = _seed_user(db, email="admin@example.example", role_name="admin")
            cert = _seed_certificate(
                db, owner=owner, public_key=public_key, settings=settings
            )
            serial = cert.serial_number

            # Pre-condition: not revoked, status is not "revoked".
            assert _crl_count(db, serial) == 0
            assert status_of(db, cert) != STATUS_REVOKED

            first_revoked_at = None
            for i in range(num_revocations):
                role = revoker_roles[i % len(revoker_roles)]
                actor = owner if role == "owner" else admin

                result = revoke_certificate(db, actor, cert.id)

                # Effect + idempotence invariant, checked after every call:
                assert _crl_count(db, serial) == 1
                assert status_of(db, cert) == STATUS_REVOKED
                assert result.serial_number == serial

                if i == 0:
                    assert result.newly_revoked is True
                    first_revoked_at = result.revoked_at
                else:
                    assert result.newly_revoked is False
                    # The authoritative revocation timestamp never moves.
                    assert result.revoked_at == first_revoked_at
        finally:
            db.close()


@_PBT
@given(key_index=_key_indexes)
def test_admin_can_revoke_other_users_certificate(key_index: int) -> None:
    """An admin may revoke a certificate they do not own (R10.2).

    Validates: Requirements 10.1
    """
    public_key = _PUBLIC_KEY_POOL[key_index]
    with tempfile.TemporaryDirectory() as tmp:
        settings = _make_settings(str(Path(tmp) / "ca_key.pem"))
        db = _make_session()
        try:
            owner = _seed_user(db, email="owner@example.example", role_name="user")
            admin = _seed_user(db, email="admin@example.example", role_name="admin")
            cert = _seed_certificate(
                db, owner=owner, public_key=public_key, settings=settings
            )

            result = revoke_certificate(db, admin, cert.id)
            assert result.newly_revoked is True
            assert _crl_count(db, cert.serial_number) == 1
            assert status_of(db, cert) == STATUS_REVOKED
        finally:
            db.close()


@_PBT
@given(key_index=_key_indexes)
def test_non_owner_non_admin_cannot_revoke(key_index: int) -> None:
    """A stranger cannot revoke someone else's certificate (R3.4 / R10 scope).

    The call is refused and leaves the CRL untouched, so revocation can never be
    used to probe for or tamper with another user's certificate.

    Validates: Requirements 10.1
    """
    public_key = _PUBLIC_KEY_POOL[key_index]
    with tempfile.TemporaryDirectory() as tmp:
        settings = _make_settings(str(Path(tmp) / "ca_key.pem"))
        db = _make_session()
        try:
            owner = _seed_user(db, email="owner@example.example", role_name="user")
            stranger = _seed_user(
                db, email="stranger@example.example", role_name="user"
            )
            cert = _seed_certificate(
                db, owner=owner, public_key=public_key, settings=settings
            )

            raised = False
            try:
                revoke_certificate(db, stranger, cert.id)
            except RevocationError:
                raised = True
            assert raised is True
            assert _crl_count(db, cert.serial_number) == 0
            assert status_of(db, cert) != STATUS_REVOKED
        finally:
            db.close()


# --- CRL export unit tests (R10; build_crl) ----------------------------------


def test_build_crl_lists_revoked_serial() -> None:
    """A revoked serial appears in the signed X.509 CRL, verifiable by the CA."""
    from cryptography import x509

    with tempfile.TemporaryDirectory() as tmp:
        settings = _make_settings(str(Path(tmp) / "ca_key.pem"))
        db = _make_session()
        try:
            owner = _seed_user(db, email="owner@example.example", role_name="user")
            cert = _seed_certificate(
                db,
                owner=owner,
                public_key=_PUBLIC_KEY_POOL[0],
                settings=settings,
            )
            revoke_certificate(db, owner, cert.id)

            crl_pem = certificate_service.build_crl(db, settings)
            crl = x509.load_pem_x509_crl(crl_pem)

            serial_int = int(cert.serial_number, 16)
            entry = crl.get_revoked_certificate_by_serial_number(serial_int)
            assert entry is not None

            # The CRL is signed by the root CA.
            root = x509.load_pem_x509_certificate(
                ca_service.root_certificate_pem(db).encode("ascii")
            )
            assert crl.is_signature_valid(root.public_key()) is True
        finally:
            db.close()


def test_build_crl_empty_is_valid_and_signed() -> None:
    """With no revocations the CRL is still a well-formed, CA-signed artifact."""
    from cryptography import x509

    with tempfile.TemporaryDirectory() as tmp:
        settings = _make_settings(str(Path(tmp) / "ca_key.pem"))
        db = _make_session()
        try:
            ca_service.bootstrap(db, settings)
            crl_pem = certificate_service.build_crl(db, settings)
            crl = x509.load_pem_x509_crl(crl_pem)

            assert len(crl) == 0
            root = x509.load_pem_x509_certificate(
                ca_service.root_certificate_pem(db).encode("ascii")
            )
            assert crl.is_signature_valid(root.public_key()) is True
        finally:
            db.close()


def test_double_revoke_reports_already_revoked() -> None:
    """A second revocation reports already-revoked and adds no duplicate (R10.5)."""
    with tempfile.TemporaryDirectory() as tmp:
        settings = _make_settings(str(Path(tmp) / "ca_key.pem"))
        db = _make_session()
        try:
            owner = _seed_user(db, email="owner@example.example", role_name="user")
            cert = _seed_certificate(
                db,
                owner=owner,
                public_key=_PUBLIC_KEY_POOL[0],
                settings=settings,
            )

            first = revoke_certificate(db, owner, cert.id)
            second = revoke_certificate(db, owner, cert.id)

            assert first.newly_revoked is True
            assert second.newly_revoked is False
            assert second.revoked_at == first.revoked_at
            assert _crl_count(db, cert.serial_number) == 1
        finally:
            db.close()
