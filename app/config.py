"""Runtime settings, read from environment variables (see .env.example)."""
import os
from dataclasses import dataclass, field


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    database_url: str = field(default_factory=lambda: os.getenv("DATABASE_URL", "sqlite:///./fgtmgr.db"))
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
    secure_cookies: bool = field(default_factory=lambda: _bool("FGTMGR_SECURE_COOKIES", True))


settings = Settings()
