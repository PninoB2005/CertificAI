"""Property 8 — No private key material in any serialized response.

For every API response model produced by the certificate/user serializers, the
serialized output contains no private-key field and no private-key material: the
model's declared field set excludes any key named like a private key
(``private``/``private_key``/``priv``/``secret``/``encrypted_key``), and dumping
a populated instance never emits a PKCS#1/PKCS#8/EC private-key PEM marker — even
when the source object the serializer is built from tries to *smuggle in*
extra private-key-looking attributes.

Validates: Requirements 5.2, 6.3, 8.2, 11.5

Test setup
----------
The response serializers under test are pure Pydantic models
(:class:`app.schemas.auth.UserRead`, :class:`app.schemas.certificate.CertificateRead`
and :class:`app.schemas.certificate.CertificateListResponse`), so no DB, CA, or
crypto machinery is needed. Each example builds a serializer from a *source
object* — a plain namespace standing in for an ORM row — using the serializer's
own ``from_*`` constructor, then inspects both the declared field set and the
JSON dump.

The adversarial part: Hypothesis draws a set of private-key-looking attribute
names (and PEM-shaped private-key values) that the test *attaches to the source
object* before serialization. The explicit ``from_user`` / ``from_certificate``
constructors read only whitelisted public columns, so these smuggled attributes
must never surface in the output. Public field values are also drawn by
Hypothesis to vary the dump. The property runs >=100 examples; there is no heavy
per-example cost, so the default deadline is kept (with ``function_scoped_fixture``
not applicable here).
"""

from __future__ import annotations

import json
from types import SimpleNamespace

from hypothesis import given, settings
from hypothesis import strategies as st

from app.schemas.auth import UserRead
from app.schemas.certificate import CertificateListResponse, CertificateRead

# --- What counts as "private-key material" ----------------------------------
# A field whose name contains any of these tokens is forbidden on a response
# serializer. "public" is explicitly allowed (public_key_pem is a public
# artifact), so matching is purely on these private-signalling substrings.
_FORBIDDEN_NAME_TOKENS = (
    "private",
    "priv",
    "secret",
    "passphrase",
    "password",
)
# An exact-name blocklist for compound names that do not contain the tokens
# above but still denote key material.
_FORBIDDEN_EXACT_NAMES = (
    "private_key",
    "private_key_pem",
    "encrypted_key",
    "encrypted_private_key",
    "key",
    "key_pem",
    "privkey",
    "sk",
)
# PEM markers that only ever appear in *private*-key material. These must never
# occur in any serialized response body.
_PRIVATE_KEY_PEM_MARKERS = (
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
)


def _field_name_is_private(name: str) -> bool:
    """True iff a field name denotes private-key material.

    ``public`` is never private; otherwise a name is private if it contains any
    forbidden token or exactly matches a known key-material name.
    """
    lowered = name.lower()
    if "public" in lowered:
        return False
    if any(token in lowered for token in _FORBIDDEN_NAME_TOKENS):
        return True
    return lowered in _FORBIDDEN_EXACT_NAMES


def _dump_has_no_private_material(dumped: dict) -> None:
    """Assert a serialized mapping carries no private field name and no PEM key.

    Checks field names recursively (nested models dump to nested dicts) and
    scans the full JSON text for any private-key PEM marker.
    """
    def _walk(obj: object) -> None:
        if isinstance(obj, dict):
            for key, value in obj.items():
                assert not _field_name_is_private(str(key)), (
                    f"serialized response leaked a private-key field: {key!r}"
                )
                _walk(value)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)

    _walk(dumped)

    as_text = json.dumps(dumped, default=str)
    for marker in _PRIVATE_KEY_PEM_MARKERS:
        assert marker not in as_text, (
            f"serialized response leaked private-key PEM material: {marker!r}"
        )


# --- Adversarial "smuggled" private-key attributes --------------------------
# Names an attacker (or a careless caller) might hang on the source ORM object
# hoping the serializer mirrors it into the response.
_smuggle_names = st.sampled_from(
    [
        "private_key",
        "private_key_pem",
        "encrypted_key",
        "encrypted_private_key",
        "priv_key",
        "secret_key",
        "key",
        "key_pem",
        "passphrase",
        "password",
        "sk",
        "ca_private_key",
    ]
)
# A PEM-shaped private-key value to attach to those attributes, so if the
# serializer *did* mirror it the PEM-marker scan would also catch it.
_FAKE_PRIVATE_PEM = (
    "-----BEGIN PRIVATE KEY-----\nMIIBVAIBADANBgkqh\n-----END PRIVATE KEY-----\n"
)
_smuggle_values = st.sampled_from([_FAKE_PRIVATE_PEM, "s3cret-passphrase", "deadbeef"])
_smuggled_attrs = st.dictionaries(
    keys=_smuggle_names, values=_smuggle_values, min_size=0, max_size=6
)


def _attach(obj: SimpleNamespace, extras: dict) -> SimpleNamespace:
    """Attach smuggled private-key-looking attributes to a source object."""
    for name, value in extras.items():
        setattr(obj, name, value)
    return obj


# Free-text public field values (kept printable and bounded).
_text = st.text(
    alphabet=st.characters(min_codepoint=0x20, max_codepoint=0x7E),
    min_size=0,
    max_size=40,
)
_nonempty_text = _text.filter(lambda s: s != "")
_ids = st.integers(min_value=1, max_value=10**9)
_roles = st.sampled_from(["user", "admin"])
_statuses = st.sampled_from(["valid", "expired", "revoked"])

_PBT = settings(max_examples=150, deadline=None)


# --- Property 8: user serializer --------------------------------------------


@_PBT
@given(
    uid=_ids,
    email=_nonempty_text,
    name=_nonempty_text,
    role=_roles,
    cn=st.one_of(st.none(), _text),
    org=st.one_of(st.none(), _text),
    country=st.one_of(st.none(), _text),
    smuggled=_smuggled_attrs,
)
def test_user_response_never_exposes_private_material(
    uid: int,
    email: str,
    name: str,
    role: str,
    cn: str | None,
    org: str | None,
    country: str | None,
    smuggled: dict,
) -> None:
    """``UserRead`` never serializes a private field, even under smuggling.

    A source user object carrying arbitrary extra private-key-looking attributes
    is serialized via ``UserRead.from_user``; the declared fields and the JSON
    dump contain no private field name and no private-key PEM (R5.2, R6.3,
    R11.5).

    Validates: Requirements 5.2, 6.3, 8.2, 11.5
    """
    source = _attach(
        SimpleNamespace(
            id=uid,
            email=email,
            name=name,
            role=SimpleNamespace(name=role),
            identity_common_name=cn,
            identity_organization=org,
            identity_country=country,
        ),
        smuggled,
    )

    view = UserRead.from_user(source)

    # No declared field (nested included) is a private field.
    for field_name in UserRead.model_fields:
        assert not _field_name_is_private(field_name)

    _dump_has_no_private_material(view.model_dump())
    _dump_has_no_private_material(json.loads(view.model_dump_json()))


# --- Property 8: certificate serializer -------------------------------------


@_PBT
@given(
    cid=_ids,
    serial=_nonempty_text,
    subject=_nonempty_text,
    issuer=_nonempty_text,
    public_key_pem=_text,
    cert_pem=_text,
    signature_algorithm=_nonempty_text,
    status=_statuses,
    smuggled=_smuggled_attrs,
)
def test_certificate_response_never_exposes_private_material(
    cid: int,
    serial: str,
    subject: str,
    issuer: str,
    public_key_pem: str,
    cert_pem: str,
    signature_algorithm: str,
    status: str,
    smuggled: dict,
) -> None:
    """``CertificateRead`` never serializes a private field, even under smuggling.

    A source certificate object carrying arbitrary extra private-key-looking
    attributes is serialized via ``CertificateRead.from_certificate``; the
    declared fields and the JSON dump contain no private field name and no
    private-key PEM (R5.2, R6.3, R8.2, R11.5).

    Validates: Requirements 5.2, 6.3, 8.2, 11.5
    """
    from datetime import datetime, timezone

    source = _attach(
        SimpleNamespace(
            id=cid,
            serial_number=serial,
            subject=subject,
            issuer=issuer,
            public_key_pem=public_key_pem,
            cert_pem=cert_pem,
            signature_algorithm=signature_algorithm,
            issued_at=datetime(2024, 1, 1, tzinfo=timezone.utc),
            expires_at=datetime(2025, 1, 1, tzinfo=timezone.utc),
        ),
        smuggled,
    )

    view = CertificateRead.from_certificate(source, status=status)  # type: ignore[arg-type]

    for field_name in CertificateRead.model_fields:
        assert not _field_name_is_private(field_name)

    _dump_has_no_private_material(view.model_dump())
    _dump_has_no_private_material(json.loads(view.model_dump_json()))

    # A list wrapper of such views is equally clean.
    listed = CertificateListResponse(certificates=[view, view])
    _dump_has_no_private_material(json.loads(listed.model_dump_json()))


# --- Unit tests: concrete no-leak examples ----------------------------------


def test_user_read_field_set_excludes_secrets() -> None:
    """``UserRead`` exposes only public account fields (R5.2/R6.3)."""
    assert set(UserRead.model_fields) == {"id", "email", "name", "role", "identity"}


def test_certificate_read_field_set_is_public_only() -> None:
    """``CertificateRead`` exposes only public certificate fields (R8.2)."""
    assert set(CertificateRead.model_fields) == {
        "id",
        "serial_number",
        "subject",
        "issuer",
        "public_key_pem",
        "cert_pem",
        "signature_algorithm",
        "issued_at",
        "expires_at",
        "status",
    }


def test_smuggled_private_key_attr_does_not_leak_into_certificate_view() -> None:
    """A private-key attribute on the source object never reaches the response."""
    from datetime import datetime, timezone

    source = SimpleNamespace(
        id=1,
        serial_number="0a",
        subject="CN=Ada",
        issuer="CN=CertificAI Root CA",
        public_key_pem="-----BEGIN PUBLIC KEY-----\nAAA\n-----END PUBLIC KEY-----\n",
        cert_pem="-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n",
        signature_algorithm="sha256WithRSAEncryption",
        issued_at=datetime(2024, 1, 1, tzinfo=timezone.utc),
        expires_at=datetime(2025, 1, 1, tzinfo=timezone.utc),
        # Smuggled private material:
        private_key_pem=_FAKE_PRIVATE_PEM,
        encrypted_key=_FAKE_PRIVATE_PEM,
    )
    view = CertificateRead.from_certificate(source, status="valid")  # type: ignore[arg-type]
    dumped = view.model_dump_json()
    assert "private_key" not in dumped
    assert "encrypted_key" not in dumped
    assert "BEGIN PRIVATE KEY" not in dumped
