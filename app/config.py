"""Runtime settings, read from environment variables (see .env.example)."""
import os
from dataclasses import dataclass, field


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _cookie_mode(value: str) -> str:
    v = value.strip().lower()
    if v in {"1", "true", "yes", "on"}:
        return "true"
    if v in {"0", "false", "no", "off"}:
        return "false"
    return "auto"


def _database_url() -> str:
    """DATABASE_URL wins; else build a Postgres URL from POSTGRES_* (password escaped); else SQLite."""
    if os.getenv("DATABASE_URL"):
        return os.environ["DATABASE_URL"]
    if os.getenv("POSTGRES_HOST"):
        from sqlalchemy import URL
        return URL.create(
            "postgresql+psycopg",
            username=os.getenv("POSTGRES_USER", "fgtmgr"),
            password=os.getenv("POSTGRES_PASSWORD", ""),
            host=os.environ["POSTGRES_HOST"],
            port=int(os.getenv("POSTGRES_PORT", "5432")),
            database=os.getenv("POSTGRES_DB", "fgtmgr"),
        ).render_as_string(hide_password=False)
    return "sqlite:///./fgtmgr.db"


@dataclass(frozen=True)
class Settings:
    database_url: str = field(default_factory=_database_url)
    # Fernet key (urlsafe base64, 32 bytes) used to encrypt API tokens at rest.
    master_key: str = field(default_factory=lambda: os.getenv("FGTMGR_MASTER_KEY", ""))
    session_secret: str = field(default_factory=lambda: os.getenv("FGTMGR_SESSION_SECRET", ""))
    admin_user: str = field(default_factory=lambda: os.getenv("FGTMGR_ADMIN_USER", "admin"))
    admin_password: str = field(default_factory=lambda: os.getenv("FGTMGR_ADMIN_PASSWORD", ""))
    # Name of the REST API admin the wizard creates on each FortiGate.
    api_user_name: str = field(default_factory=lambda: os.getenv("FGTMGR_API_USER", "fgtmgr-api"))
    # Source IP the FortiGates see for this manager. Empty = auto-detect from the SSH session.
    trusthost: str = field(default_factory=lambda: os.getenv("FGTMGR_TRUSTHOST", ""))
    allow_unsupported: bool = field(default_factory=lambda: _bool("FGTMGR_ALLOW_UNSUPPORTED"))
    # auto: mark the login cookie Secure only when the request arrived over HTTPS (directly, or via a
    # trusted proxy's X-Forwarded-Proto). true: always Secure (login fails over http). false: never.
    secure_cookies: str = field(default_factory=lambda: _cookie_mode(os.getenv("FGTMGR_SECURE_COOKIES", "auto")))


settings = Settings()
