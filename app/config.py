"""Settings, read from the environment.

Everything has a safe default, so a fresh install needs no .env at all. The GUI
admin account is created in the browser on first start (not from .env), and the
encryption/session secret is generated into the data volume if not given. That
avoids the classic problem of a password with ``$`` or ``#`` being mangled by
Docker Compose's .env parsing.
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


def _env(name: str, default: str = "") -> str:
    value = os.environ.get(name, default)
    value = value.strip()
    # Tolerate quotes that survived .env parsing (e.g. FMAN_X="abc" passed literally).
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    return value


def _bool(name: str, default: bool) -> bool:
    v = _env(name, "true" if default else "false").lower()
    return v in ("1", "true", "yes", "on")


@dataclass
class Settings:
    data_dir: Path
    database_url: str
    secret_key: str
    secure_cookies: bool
    drift_interval_min: int
    trusthost: str
    api_user: str
    verify_tls: bool
    session_hours: int
    ssh_timeout: float
    ssh_command_timeout: float


def _load_secret(data_dir: Path) -> str:
    given = _env("FMAN_SECRET_KEY")
    if given:
        return given
    path = data_dir / "secret.key"
    if path.exists():
        return path.read_text().strip()
    data_dir.mkdir(parents=True, exist_ok=True)
    key = secrets.token_urlsafe(48)
    path.write_text(key)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return key


def load_settings() -> Settings:
    data_dir = Path(_env("FMAN_DATA_DIR", "/data"))
    data_dir.mkdir(parents=True, exist_ok=True)
    return Settings(
        data_dir=data_dir,
        database_url=_env("FMAN_DATABASE_URL", f"sqlite:///{data_dir / 'fman.db'}"),
        secret_key=_load_secret(data_dir),
        secure_cookies=_bool("FMAN_SECURE_COOKIES", False),
        drift_interval_min=int(_env("FMAN_DRIFT_INTERVAL_MIN", "15") or 0),
        trusthost=_env("FMAN_TRUSTHOST"),
        api_user=_env("FMAN_API_USER", "fman-api"),
        verify_tls=_bool("FMAN_VERIFY_TLS", False),
        session_hours=int(_env("FMAN_SESSION_HOURS", "12") or 12),
        ssh_timeout=float(_env("FMAN_SSH_TIMEOUT", "60") or 60),
        ssh_command_timeout=float(_env("FMAN_SSH_COMMAND_TIMEOUT", "30") or 30),
    )


settings = load_settings()
