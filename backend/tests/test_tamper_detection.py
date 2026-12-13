"""Property 20 — Tamper detection (metamorphic).

For every signed document and every *non-empty* byte mutation of it,
:func:`app.services.verification_service.verify_document` reports the overall
label ``DOCUMENTO ALTERADO``.

Validates: Requirements 12.4

Why metamorphic
---------------
We never have to know the "correct" verification of an arbitrary mutated
document in isolation. Instead we exploit a metamorphic relation: sign a
document ``d`` with a trusted, valid, matching certificate (so verifying ``d``
itself yields ``FIRMA VÁLIDA``), then apply any mutation that changes the bytes
(``d' != d``) and assert the *label changes to* ``DOCUMENTO ALTERADO``. The
signing certificate is trusted, in-date, and not revoked, so the only check that
can flip for ``d'`` is the digest-match check — isolating R12.4.

Mutations exercised
-------------------
A single :func:`_mutate` strategy covers the full "non-empty byte mutation"
space the property quantifies over: single/multiple byte flips, insertions,
deletions, truncation, and appends. Every generated mutation is guaranteed to
differ from the original bytes (empty mutations that would leave ``d`` unchanged
are rejected), matching "every non-empty byte mutation of it".

Test setup
----------
Key-pair + certificate generation (RSA dominates) is the expensive part, so a
small module-level pool of pre-built trusted signer bundles (encrypted key +
matching CA-issued certificate, mixing RSA and EC) and a single shared in-memory
SQLite CA are created once. Hypothesis then only picks *which* signer, *which*
base document, and *how* to mutate it. The deadline is disabled and slow/large
health checks suppressed; the property still runs >=100 examples.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.models import Base
from app.services import ca_service, crypto_service
from app.services.signing_service import sign_document
from app.services.verification_service import (
    CHECK_DIGEST_MATCH,
    LABEL_TAMPERED,
    LABEL_VALID,
    verify_document,
)

_TEST_JWT_SECRET = "tamper-detection-secret"
_CA_NAME = "CertificAI Root CA"
_CA_PASSPHRASE = "Str0ng-CA-Pass!"
_KEY_PASSWORD = "S1gn-Key-P@ss!"


def _make_settings(ca_key_path: str) -> Settings:
    return Settings(
        _env_file=None,
        JWT_SECRET=_TEST_JWT_SECRET,
        CA_KEY_PASSPHRASE=_CA_PASSPHRASE,
        CA_KEY_PATH=ca_key_path,
        CA_NAME=_CA_NAME,
    )


def _make_engine_session() -> tuple[object, Session]:
    """Create a persistent in-memory SQLite engine + session with the schema.

    The engine is returned alongside the session so it stays referenced for the
    life of the module (a ``StaticPool`` in-memory DB is discarded once its
    engine is garbage-collected).
    """
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    return engine, session


@dataclass(frozen=True)
class _SignerBundle:
    """A trusted signer: encrypted key + its matching CA-issued certificate."""

    encrypted_key_pem: bytes
    cert_pem: str


# A single CA/session shared by the pool build and the verification calls: the
# certificates must be issued by the same root that ``verify_document`` reads
# back through ``ca_service.root_certificate_pem`` for them to be trusted.
_TMPDIR = tempfile.TemporaryDirectory()
_SETTINGS = _make_settings(str(Path(_TMPDIR.name) / "ca_key.pem"))
_ENGINE, _DB = _make_engine_session()


def _build_signer_pool() -> list[_SignerBundle]:
    """Pre-build trusted signer bundles (mix of RSA and EC) under the shared CA.

    Each bundle generates a key pair, encrypts the private key as PKCS#8 under a
    fixed password, and issues a CA-signed certificate over the matching public
    key. Built once so each example only pays for sign + verify, not key
    generation or issuance.
    """
    ca_service.bootstrap(_DB, _SETTINGS)
    specs = [
        ("Alice RSA", "alice@example.example", True),
        ("Bob RSA", "bob@example.example", True),
        ("Carol EC", "carol@example.example", False),
    ]
    bundles: list[_SignerBundle] = []
    for name, email, is_rsa in specs:
        private_key = (
            crypto_service.generate_rsa_key()
            if is_rsa
            else crypto_service.generate_ec_key()
        )
        encrypted = crypto_service.encrypt_private_key(private_key, _KEY_PASSWORD)
        issued = ca_service.issue_certificate(
            _DB,
            identity_name=name,
            identity_email=email,
            public_key=private_key.public_key(),
            settings=_SETTINGS,
        )
        bundles.append(
            _SignerBundle(encrypted_key_pem=encrypted, cert_pem=issued.cert_pem)
        )
    return bundles


_SIGNER_POOL = _build_signer_pool()
_signer_indexes = st.integers(min_value=0, max_value=len(_SIGNER_POOL) - 1)

# Base documents: arbitrary binary payloads including the empty document. The
# signature is over raw bytes, so no PDF structure is required (that is Property
# 19's concern). Kept small so mutation + re-verify stays fast.
_documents = st.binary(min_size=0, max_size=256)


@st.composite
def _mutations(draw: st.DrawFn, original: bytes) -> bytes:
    """Produce a byte sequence that differs from ``original`` (non-empty change).

    Covers the mutation families the property quantifies over — flip, insert,
    delete, truncate, append — by choosing one and retrying until the result
    actually differs from ``original`` (so a no-op flip or an identity edit is
    never asserted on). This directly realizes "every non-empty byte mutation of
    it".
    """
    kind = draw(
        st.sampled_from(["flip", "insert", "delete", "truncate", "append"])
    )
    data = bytearray(original)

    if kind == "append" or not data:
        # Appending always changes the bytes and is the only mutation available
        # for the empty document.
        extra = draw(st.binary(min_size=1, max_size=16))
        return bytes(data) + extra

    if kind == "flip":
        # Flip one or more bytes to a different value.
        count = draw(st.integers(min_value=1, max_value=len(data)))
        positions = draw(
            st.lists(
                st.integers(min_value=0, max_value=len(data) - 1),
                min_size=1,
                max_size=count,
                unique=True,
            )
        )
        for pos in positions:
            data[pos] = (data[pos] + draw(st.integers(1, 255))) % 256
        result = bytes(data)
    elif kind == "insert":
        pos = draw(st.integers(min_value=0, max_value=len(data)))
        chunk = draw(st.binary(min_size=1, max_size=16))
        result = bytes(data[:pos]) + chunk + bytes(data[pos:])
    elif kind == "delete":
        pos = draw(st.integers(min_value=0, max_value=len(data) - 1))
        result = bytes(data[:pos]) + bytes(data[pos + 1 :])
    else:  # truncate
        cut = draw(st.integers(min_value=0, max_value=len(data) - 1))
        result = bytes(data[:cut])

    if result == original:
        # The chosen edit happened to be a no-op (e.g. deleting into an equal
        # prefix); fall back to an append, which always changes the bytes.
        extra = draw(st.binary(min_size=1, max_size=16))
        return original + extra
    return result


_PBT = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.data_too_large,
    ],
)


# --- Property 20 -------------------------------------------------------------


@_PBT
@given(data=st.data(), document=_documents, signer_index=_signer_indexes)
def test_any_mutation_reports_documento_alterado(
    data: st.DataObject, document: bytes, signer_index: int
) -> None:
    """Any non-empty mutation of a signed document verifies as DOCUMENTO ALTERADO.

    Sign ``document`` with a trusted, in-date, non-revoked, matching
    certificate, then verify a mutated copy ``document' != document``. Because
    only the digest-match check can flip, the overall label must be
    ``DOCUMENTO ALTERADO`` and the ``digest_match`` check must be ``False``.

    Validates: Requirements 12.4
    """
    bundle = _SIGNER_POOL[signer_index]
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )

    mutated = data.draw(_mutations(document))
    # Metamorphic precondition: the mutation genuinely changed the bytes.
    assert mutated != document

    verdict = verify_document(
        _DB, mutated, result.envelope, bundle.cert_pem, settings=_SETTINGS
    )

    assert verdict.overall_label == LABEL_TAMPERED
    assert verdict.checks[CHECK_DIGEST_MATCH] is False


# --- Unit tests: concrete anchors -------------------------------------------


def test_unmodified_document_is_valid() -> None:
    """The baseline of the metamorphic relation: the original verifies as valid.

    Guards against a vacuous property — tamper detection is only meaningful if
    the *unmutated* document reports ``FIRMA VÁLIDA`` under the same signer.
    """
    bundle = _SIGNER_POOL[0]
    document = b"%PDF-1.7\nunmodified document\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    verdict = verify_document(
        _DB, document, result.envelope, bundle.cert_pem, settings=_SETTINGS
    )
    assert verdict.overall_label == LABEL_VALID
    assert verdict.checks[CHECK_DIGEST_MATCH] is True


def test_single_byte_flip_detected() -> None:
    """A concrete single-byte flip is reported as DOCUMENTO ALTERADO (R12.4)."""
    bundle = _SIGNER_POOL[0]
    document = b"%PDF-1.7\nflip me\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    tampered = bytearray(document)
    tampered[0] ^= 0x01
    verdict = verify_document(
        _DB, bytes(tampered), result.envelope, bundle.cert_pem, settings=_SETTINGS
    )
    assert verdict.overall_label == LABEL_TAMPERED


def test_append_detected() -> None:
    """Appending bytes to a signed document is tamper (R12.4)."""
    bundle = _SIGNER_POOL[-1]  # EC signer
    document = b"%PDF-1.7\nappend case\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    verdict = verify_document(
        _DB,
        document + b"extra",
        result.envelope,
        bundle.cert_pem,
        settings=_SETTINGS,
    )
    assert verdict.overall_label == LABEL_TAMPERED
