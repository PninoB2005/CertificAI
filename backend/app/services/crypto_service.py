"""CryptoService — cryptographic primitives for CertificAI.

This module is a *pure wrapper* over the PyCA ``cryptography`` library. It owns
every cryptographic primitive the application needs and defines no custom crypto
of its own (R18.4): key generation, hashing, signing/verification, PKCS#8
password-based encryption/decryption, and PEM (de)serialization.

Design constraints
------------------
* **No database, no I/O, no global state.** Every function is pure with respect
  to its arguments so ``CAService`` (task 13) and ``SigningService`` (task 21)
  can import and compose it freely, and so the property tests can exercise it in
  isolation.
* **No custom primitives (R18.4).** Algorithms and encodings are delegated to
  PyCA ``cryptography``. The only choices this module makes are *which* vetted
  primitive to use: RSA-2048 and EC-P256 for keys, SHA-256 for digests,
  RSA-PSS (MGF1/SHA-256, max salt length) and ECDSA/SHA-256 for signatures, and
  ``BestAvailableEncryption`` for PKCS#8 private-key protection.
* **Algorithm dispatch by key type.** ``sign`` / ``verify`` inspect the key
  object and apply RSA-PSS for RSA keys and ECDSA for elliptic-curve keys, so
  callers never have to branch on algorithm themselves.

Private keys handled here are never persisted by this module; user keys are
returned as encrypted PKCS#8 bytes for one-time download (R6.3, R11.5) and the
CA key is encrypted by ``CAService`` using the same helpers.
"""

from __future__ import annotations

from typing import Union

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.types import (
    PrivateKeyTypes,
    PublicKeyTypes,
)
from cryptography.x509 import Certificate, load_pem_x509_certificate

# Supported key material. The application only ever uses RSA and EC-P256 keys;
# these aliases make the dispatch helpers and type hints explicit.
SupportedPrivateKey = Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey]
SupportedPublicKey = Union[rsa.RSAPublicKey, ec.EllipticCurvePublicKey]

# RSA modulus size (R: RSA-2048) and the named curve for EC keys (EC-P256).
RSA_KEY_SIZE = 2048
RSA_PUBLIC_EXPONENT = 65537
EC_CURVE = ec.SECP256R1()


class CryptoError(Exception):
    """Raised for invalid cryptographic input (bad key, wrong password).

    Keeping a single typed error lets callers (CAService, SigningService, and
    the API layer) translate any failure into a uniform response without having
    to know the PyCA exception taxonomy. Signature-verification *failure* is not
    reported through this exception — :func:`verify` returns ``False`` instead,
    so verification is total with respect to validity.
    """


# --- Key generation ----------------------------------------------------------


def generate_rsa_key() -> rsa.RSAPrivateKey:
    """Generate a fresh RSA-2048 private key (public exponent 65537)."""
    return rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=RSA_KEY_SIZE,
    )


def generate_ec_key() -> ec.EllipticCurvePrivateKey:
    """Generate a fresh EC private key on the NIST P-256 (secp256r1) curve."""
    return ec.generate_private_key(EC_CURVE)


# --- Hashing -----------------------------------------------------------------


def sha256_digest(data: bytes) -> bytes:
    """Return the SHA-256 digest (32 raw bytes) of ``data``."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()


# --- Signing / verification (dispatch by key type) ---------------------------


def sign(private_key: SupportedPrivateKey, data: bytes) -> bytes:
    """Sign ``data`` with ``private_key``, choosing the algorithm by key type.

    RSA keys use RSA-PSS with MGF1/SHA-256 and the maximum salt length; EC keys
    use ECDSA with SHA-256. The data is hashed internally with SHA-256, so
    callers pass the raw message bytes.
    """
    if isinstance(private_key, rsa.RSAPrivateKey):
        return private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        return private_key.sign(data, ec.ECDSA(hashes.SHA256()))
    raise CryptoError(f"unsupported private key type: {type(private_key)!r}")


def verify(public_key: SupportedPublicKey, signature: bytes, data: bytes) -> bool:
    """Return ``True`` iff ``signature`` is a valid signature of ``data``.

    Mirrors :func:`sign`: RSA keys are verified with RSA-PSS (MGF1/SHA-256, max
    salt length) and EC keys with ECDSA/SHA-256. This function is *total with
    respect to validity* — an invalid or corrupted signature yields ``False``
    rather than raising, which keeps the verification property simple to state.
    An unsupported key type is a programming error and still raises
    :class:`CryptoError`.
    """
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                signature,
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            return True
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
            return True
    except InvalidSignature:
        return False
    raise CryptoError(f"unsupported public key type: {type(public_key)!r}")


# --- PKCS#8 private-key encryption / decryption ------------------------------


def encrypt_private_key(private_key: SupportedPrivateKey, password: str) -> bytes:
    """Serialize ``private_key`` to encrypted PKCS#8 PEM using ``password``.

    Uses PyCA ``BestAvailableEncryption`` so the strongest password-based
    scheme available in the installed ``cryptography`` build protects the key.
    The result is PEM-wrapped (``-----BEGIN ENCRYPTED PRIVATE KEY-----``) and is
    what the API streams to the user for one-time download (R6.3) and what
    CAService stores for the CA key (R5.2).
    """
    if not isinstance(password, str) or password == "":
        # BestAvailableEncryption requires a non-empty passphrase; an empty one
        # would silently fall back to no encryption, which must never happen for
        # a private key.
        raise CryptoError("a non-empty password is required to encrypt a key")
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode("utf-8")
        ),
    )


def decrypt_private_key(pem_data: bytes, password: str) -> PrivateKeyTypes:
    """Load an encrypted PKCS#8 PEM private key using ``password``.

    Raises :class:`CryptoError` when the password is wrong or the data is not a
    loadable encrypted key, so callers get one failure type regardless of the
    underlying PyCA error (which, for a wrong password, is a ``ValueError``).
    """
    try:
        return serialization.load_pem_private_key(
            pem_data, password=password.encode("utf-8")
        )
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        # PyCA raises ValueError both for a wrong password and for malformed
        # input; neither is distinguishable by design, and callers only need to
        # know the key could not be decrypted.
        raise CryptoError("could not decrypt private key") from exc


# --- PEM (de)serialization ---------------------------------------------------


def public_key_to_pem(public_key: SupportedPublicKey) -> bytes:
    """Serialize a public key to SubjectPublicKeyInfo PEM."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_public_key_pem(pem_data: bytes) -> PublicKeyTypes:
    """Load a public key from PEM; raise :class:`CryptoError` on bad input."""
    try:
        return serialization.load_pem_public_key(pem_data)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise CryptoError("could not load public key") from exc


def private_key_to_pem(private_key: SupportedPrivateKey) -> bytes:
    """Serialize an *unencrypted* PKCS#8 PEM private key.

    Only for in-memory round trips and tests; the application never persists an
    unencrypted private key. For download/at-rest use :func:`encrypt_private_key`.
    """
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_private_key_pem(
    pem_data: bytes, password: str | None = None
) -> PrivateKeyTypes:
    """Load a private key from PEM, optionally decrypting with ``password``."""
    pwd = password.encode("utf-8") if password is not None else None
    try:
        return serialization.load_pem_private_key(pem_data, password=pwd)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise CryptoError("could not load private key") from exc


def certificate_to_pem(certificate: Certificate) -> bytes:
    """Serialize an X.509 certificate to PEM."""
    return certificate.public_bytes(encoding=serialization.Encoding.PEM)


def load_certificate_pem(pem_data: bytes) -> Certificate:
    """Load an X.509 certificate from PEM; raise :class:`CryptoError` on error."""
    try:
        return load_pem_x509_certificate(pem_data)
    except (ValueError, TypeError) as exc:
        raise CryptoError("could not load certificate") from exc


def public_keys_match(
    left: SupportedPublicKey, right: SupportedPublicKey
) -> bool:
    """Return ``True`` iff two public keys are byte-for-byte identical.

    Compares the canonical SubjectPublicKeyInfo PEM encodings. Used to assert a
    decrypted key matches an expected public key (Property 12) and, later, that
    a signing key matches its certificate (Property 18).
    """
    try:
        return public_key_to_pem(left) == public_key_to_pem(right)
    except (ValueError, TypeError, AttributeError):
        return False
