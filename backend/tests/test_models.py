"""Schema-level tests for the ORM models (task 3).

These tests validate the declarative metadata without needing a live database:
- every expected table is registered,
- required unique constraints exist,
- declared foreign keys are present,
- and, critically, NO table exposes a private-key column (R6.3, R11.5).
"""

from __future__ import annotations

import re

import pytest

from app.models import Base

EXPECTED_TABLES = {
    "roles",
    "users",
    "certificate_authorities",
    "certificate_requests",
    "certificates",
    "revoked_certificates",
    "digital_signatures",
    "verification_records",
    "audit_logs",
    "ai_alerts",
}

# Column names that would indicate private-key persistence. ``public_key_pem``
# and ``encrypted_key_ref`` are explicitly allowed (public material / a mere
# reference to an encrypted store), so the pattern targets private material.
PRIVATE_KEY_PATTERN = re.compile(
    r"(private_key|privatekey|priv_key|secret_key|pkcs8|key_pem(?!_ref))",
    re.IGNORECASE,
)
ALLOWED_KEY_COLUMNS = {"public_key_pem", "encrypted_key_ref"}


def _metadata():
    return Base.metadata


def test_all_expected_tables_present() -> None:
    assert EXPECTED_TABLES.issubset(set(_metadata().tables))


@pytest.mark.parametrize(
    ("table", "column"),
    [
        ("users", "email"),
        ("certificates", "serial_number"),
        ("revoked_certificates", "serial_number"),
    ],
)
def test_unique_constraints(table: str, column: str) -> None:
    col = _metadata().tables[table].columns[column]
    assert col.unique is True, f"{table}.{column} must be unique"


def test_foreign_keys_present() -> None:
    tables = _metadata().tables

    def fk_targets(table: str) -> set[str]:
        return {fk.column.table.name for fk in tables[table].foreign_keys}

    assert "roles" in fk_targets("users")
    assert {"users"} <= fk_targets("certificate_requests")
    assert {"users", "certificate_authorities"} <= fk_targets("certificates")
    assert {"certificates"} <= fk_targets("revoked_certificates")
    assert {"users", "certificates"} <= fk_targets("digital_signatures")
    assert {"users"} <= fk_targets("verification_records")
    assert {"users"} <= fk_targets("audit_logs")
    assert {"certificate_requests"} <= fk_targets("ai_alerts")


def test_no_private_key_columns_anywhere() -> None:
    """R6.3 / R11.5: no table may store private-key material."""
    offenders: list[str] = []
    for table in _metadata().tables.values():
        for column in table.columns:
            if column.name in ALLOWED_KEY_COLUMNS:
                continue
            if PRIVATE_KEY_PATTERN.search(column.name):
                offenders.append(f"{table.name}.{column.name}")
    assert not offenders, f"private-key-like columns found: {offenders}"


def test_ca_table_has_only_reference_and_public_material() -> None:
    cols = set(_metadata().tables["certificate_authorities"].columns.keys())
    assert "encrypted_key_ref" in cols
    assert "root_cert_pem" in cols
    # No private key bytes column.
    assert "private_key" not in cols and "key_pem" not in cols
