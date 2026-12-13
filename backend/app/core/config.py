"""Application configuration.

All secrets and cryptographic configuration are read from environment variables
(or a local ``.env`` file) and never embedded in source code (R18.3). See
``backend/.env.example`` for the documented set of variables.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated

from pydantic import field_validator
from pydantic_settings import (
    BaseSettings,
    SettingsConfigDict,
    NoDecode,
)


class Settings(BaseSettings):
    """Typed, environment-backed application settings.

    Values are loaded from process environment variables first and fall back to
    a local ``.env`` file. Secret-bearing fields (``jwt_secret``,
    ``ca_key_passphrase``) intentionally have no usable default so a deployment
    fails fast if they are left unset.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Database ---
    # PostgreSQL connection URL used by SQLAlchemy/Alembic.
    database_url: str = (
        "postgresql+psycopg2://certificai:change-me@localhost:5432/certificai"
    )

    # --- JWT / auth ---
    # Secret used to sign JWTs. No default: must be provided by the environment.
    jwt_secret: str
    jwt_algorithm: str = "HS256"
    # Access-token lifetime in minutes.
    jwt_expire_minutes: int = 60

    # --- Certificate Authority ---
    # Passphrase protecting the CA private key encrypted at rest. No default.
    ca_key_passphrase: str
    # Filesystem path to the encrypted CA key store.
    ca_key_path: str = "./var/ca_key.pem"
    # Subject name embedded in the self-signed root certificate.
    ca_name: str = "CertificAI Root CA"

    # --- Uploads ---
    # Maximum accepted upload size in bytes (default 10 MiB).
    max_upload_bytes: int = 10 * 1024 * 1024
    # Accepted upload content types (comma-separated in the environment).
    allowed_content_types: Annotated[list[str], NoDecode] = ["application/pdf"]

    # --- AI risk analysis ---
    # Number of recent requests from one user that counts as a burst.
    ai_burst_threshold: int = 5
    # Burst-detection window in minutes.
    ai_burst_window_minutes: int = 10
    # Path where the trained IsolationForest model is persisted.
    ai_model_path: str = "./var/ai_model.joblib"

    # --- App ---
    # Allowed CORS origins (comma-separated in the environment).

    cors_origins: Annotated[list[str], NoDecode] = ["http://localhost:5173"]

    @field_validator("allowed_content_types", "cors_origins", mode="before")
    @classmethod
    def _split_csv(cls, value: object) -> object:
        """Accept a comma-separated string from the environment for list fields.

        Environment variables are plain strings; allow ``a,b,c`` to populate a
        list while leaving actual lists (e.g. defaults) untouched.
        """
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("max_upload_bytes", "jwt_expire_minutes")
    @classmethod
    def _positive(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("must be a positive integer")
        return value

    @field_validator("ai_burst_threshold", "ai_burst_window_minutes")
    @classmethod
    def _positive_ai(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("must be a positive integer")
        return value


@lru_cache
def get_settings() -> Settings:
    """Return a cached :class:`Settings` instance.

    Caching keeps a single settings object per process and makes the function
    usable as a FastAPI dependency.
    """
    return Settings()
