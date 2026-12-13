"""Property 21 — Corrupted signature is invalid.

For every valid signature and every corruption of its *signature bytes*,
:func:`app.services.verification_service.verify_document` reports the overall
label ``FIRMA INVÁLIDA`` — and specifically *not* ``DOCUMENTO ALTERADO``.

Validates: Requirements 12.5

Why metamorphic
---------------
As with Property 20, we never need the ground-truth verdict of an arbitrary
corrupted signature in isolation. We exploit a metamorphic relation: sign a
document ``d`` with a trusted, in-date, non-revoked, matching certificate (so
verifying ``d`` with the untouched envelope yields ``FIRMA VÁLIDA``), then
corrupt *only* the base64 ``signature`` field of the envelope while leaving the
``document_sha256`` field — and the document bytes — untouched. Because the
digest still matches the document, the only check that can flip is
``signature_valid``, which isolates R12.5 and forces the label to
``FIRMA INVÁLIDA`` rather than ``DOCUMENTO ALTERADO``.

The crucial distinction (R12.5 vs R12.4)
----------------------------------------
``DOCUMENTO ALTERADO`` (R12.4) fires when the recomputed digest differs from the
signed digest; ``FIRMA INVÁLIDA`` (R12.5) fires when the digest matches but the
signature fails cryptographic verification. This test deliberately keeps
``document_sha256`` intact and the document unchanged so ``digest_match`` stays
``True``: every corruption therefore exercises the signature-check leg alone,
and the test asserts the label is ``FIRMA INVÁLIDA`` and ``digest_match`` is
still ``True`` while ``signature_valid`` is ``False``.

Corruptions exercised
---------------------
:class:`_CorruptionRecipe` operates on the *raw* signature bytes (base64-decoded
from the envelope): single/multiple byte flips, truncation, extension (append),
and full replacement with random bytes. Every corruption is guaranteed to differ
from the original signature bytes — a corruption that happened to reproduce the
original would be a valid signature and must never be asserted invalid. The
edge case where a flipped/replaced signature keeps the *same length* is handled
explicitly: difference is enforced on the byte content, not the length, so a
same-length-but-different signature still counts as a genuine corruption.

The recipe is drawn from fixed-range strategies that do not depend on the
signature's length and is then applied with pure Python, so Hypothesis sees the
same generation shape for every example regardless of which signer's signature
(RSA vs EC, differing lengths) was selected.

Test setup
----------
Mirrors ``test_tamper_detection.py``: a module-level pool of pre-built trusted
signer bundles (encrypted key + matching CA-issued certificate, mixing RSA and
EC) and a single shared in-memory SQLite CA are created once. Hypothesis then
only picks *which* signer, *which* document, and *how* to corrupt the signature.
The deadline is disabled and slow/large health checks suppressed; the property
runs >=100 examples.
"""

from __future__ import annotations

import base64
import tempfile
from dataclasses import dataclass, replace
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
    CHECK_SIGNATURE_VALID,
    LABEL_INVALID_SIGNATURE,
    LABEL_TAMPERED,
    LABEL_VALID,
    verify_document,
)

_TEST_JWT_SECRET = "corrupted-signature-secret"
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
# signature is over raw bytes, so no PDF structure is required. Kept small so
# sign + corrupt + re-verify stays fast.
_documents = st.binary(min_size=0, max_size=256)


@dataclass(frozen=True)
class _CorruptionRecipe:
    """A length-independent recipe for corrupting arbitrary signature bytes.

    The recipe is drawn from *fixed-range* strategies that never depend on the
    signature's length, so the number and shape of Hypothesis draws is identical
    for every example regardless of which signer (and thus which signature size)
    was chosen outside the strategy. Applying the recipe to a concrete signature
    then uses pure Python (modulo arithmetic over the actual length), which keeps
    data generation consistent and avoids ``FlakyStrategyDefinition``.
    """

    kind: str
    # Fractional positions in [0, 1); mapped onto the real signature length when
    # applied. Up to four flip sites and one cut point — all fixed-size draws.
    fractions: tuple[float, ...]
    xors: tuple[int, ...]  # 1..255 deltas applied at each flip site
    extra: bytes  # bytes appended for "extend", or the body of "replace"

    def apply(self, original: bytes) -> bytes:
        """Return corrupted bytes that differ from ``original`` by content."""
        if self.kind == "flip" and original:
            data = bytearray(original)
            n = len(data)
            for frac, delta in zip(self.fractions, self.xors):
                pos = min(int(frac * n), n - 1)
                data[pos] = (data[pos] + delta) % 256
            result = bytes(data)
        elif self.kind == "truncate" and original:
            cut = min(int(self.fractions[0] * len(original)), len(original) - 1)
            result = original[:cut]
        elif self.kind == "extend":
            result = original + (self.extra or b"\x00")
        else:  # replace (also the fallback for flip/truncate on empty input)
            result = self.extra

        if result == original:
            # No-op corruption (e.g. a flip delta summing back, or replace drew
            # the same bytes): force a genuine, unambiguous difference.
            result = original + b"\x00corrupt"
        return result


# Fixed-shape strategy: every draw has constant bounds, independent of the
# signature length, so Hypothesis sees identical generation across examples.
_corruption_recipes = st.builds(
    _CorruptionRecipe,
    kind=st.sampled_from(["flip", "truncate", "extend", "replace"]),
    fractions=st.tuples(
        *[st.floats(min_value=0.0, max_value=0.999999) for _ in range(4)]
    ),
    xors=st.tuples(*[st.integers(min_value=1, max_value=255) for _ in range(4)]),
    extra=st.binary(min_size=0, max_size=24),
)


def _corrupt_envelope(envelope, corrupted_sig: bytes):
    """Return a copy of ``envelope`` with only the ``signature`` field replaced.

    ``document_sha256`` and every other field are preserved, so the digest-match
    check still passes against the original document — isolating the signature
    check (R12.5 vs R12.4).
    """
    return replace(
        envelope,
        signature=base64.b64encode(corrupted_sig).decode("ascii"),
    )


_PBT = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.data_too_large,
    ],
)


# --- Property 21 -------------------------------------------------------------


@_PBT
@given(
    document=_documents,
    signer_index=_signer_indexes,
    recipe=_corruption_recipes,
)
def test_corrupted_signature_reports_firma_invalida(
    document: bytes, signer_index: int, recipe: _CorruptionRecipe
) -> None:
    """Any corruption of a valid signature verifies as FIRMA INVÁLIDA.

    Sign ``document`` with a trusted, in-date, non-revoked, matching
    certificate, corrupt only the envelope's ``signature`` bytes (leaving the
    document and ``document_sha256`` untouched), and verify against the original
    document. Because the digest still matches, only ``signature_valid`` can
    flip: the overall label must be ``FIRMA INVÁLIDA`` (and never
    ``DOCUMENTO ALTERADO``), ``digest_match`` stays ``True`` and
    ``signature_valid`` is ``False``.

    Validates: Requirements 12.5
    """
    bundle = _SIGNER_POOL[signer_index]
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )

    original_sig = result.envelope.signature_bytes()
    corrupted_sig = recipe.apply(original_sig)
    # Metamorphic precondition: the signature genuinely changed.
    assert corrupted_sig != original_sig

    corrupted_envelope = _corrupt_envelope(result.envelope, corrupted_sig)

    verdict = verify_document(
        _DB, document, corrupted_envelope, bundle.cert_pem, settings=_SETTINGS
    )

    assert verdict.overall_label == LABEL_INVALID_SIGNATURE
    assert verdict.overall_label != LABEL_TAMPERED
    # Digest still matches the (unchanged) document; only the signature failed.
    assert verdict.checks[CHECK_DIGEST_MATCH] is True
    assert verdict.checks[CHECK_SIGNATURE_VALID] is False
    assert verdict.signature_valid is False


# --- Unit tests: concrete anchors -------------------------------------------


def test_unmodified_signature_is_valid() -> None:
    """Baseline of the metamorphic relation: the untouched signature is valid.

    Guards against a vacuous property — corrupted-signature detection is only
    meaningful if the *uncorrupted* envelope reports ``FIRMA VÁLIDA`` under the
    same signer and document.
    """
    bundle = _SIGNER_POOL[0]
    document = b"%PDF-1.7\nvalid signature\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    verdict = verify_document(
        _DB, document, result.envelope, bundle.cert_pem, settings=_SETTINGS
    )
    assert verdict.overall_label == LABEL_VALID
    assert verdict.checks[CHECK_SIGNATURE_VALID] is True


def test_single_byte_flip_in_signature_is_invalid() -> None:
    """A concrete single-byte flip in the signature reports FIRMA INVÁLIDA (R12.5).

    The document and its digest are untouched, so this is distinctly an invalid
    signature rather than a tampered document.
    """
    bundle = _SIGNER_POOL[0]
    document = b"%PDF-1.7\nflip the sig\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    sig = bytearray(result.envelope.signature_bytes())
    sig[0] ^= 0x01  # same length, different content
    corrupted = _corrupt_envelope(result.envelope, bytes(sig))
    verdict = verify_document(
        _DB, document, corrupted, bundle.cert_pem, settings=_SETTINGS
    )
    assert verdict.overall_label == LABEL_INVALID_SIGNATURE
    assert verdict.checks[CHECK_DIGEST_MATCH] is True
    assert verdict.checks[CHECK_SIGNATURE_VALID] is False


def test_truncated_signature_is_invalid() -> None:
    """Truncating the signature bytes reports FIRMA INVÁLIDA (R12.5)."""
    bundle = _SIGNER_POOL[-1]  # EC signer
    document = b"%PDF-1.7\ntruncate the sig\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    sig = result.envelope.signature_bytes()
    corrupted = _corrupt_envelope(result.envelope, sig[: len(sig) // 2])
    verdict = verify_document(
        _DB, document, corrupted, bundle.cert_pem, settings=_SETTINGS
    )
    assert verdict.overall_label == LABEL_INVALID_SIGNATURE
    assert verdict.checks[CHECK_DIGEST_MATCH] is True
    assert verdict.signature_valid is False


def test_empty_signature_is_invalid() -> None:
    """An emptied signature reports FIRMA INVÁLIDA, not DOCUMENTO ALTERADO."""
    bundle = _SIGNER_POOL[1]
    document = b"%PDF-1.7\nempty the sig\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    corrupted = _corrupt_envelope(result.envelope, b"")
    verdict = verify_document(
        _DB, document, corrupted, bundle.cert_pem, settings=_SETTINGS
    )
    assert verdict.overall_label == LABEL_INVALID_SIGNATURE
    assert verdict.overall_label != LABEL_TAMPERED
