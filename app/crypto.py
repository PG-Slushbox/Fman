"""Encryption at rest for secrets (FortiGate API tokens) and password hashing for manager users."""
import base64
import hashlib
import hmac
import os

from cryptography.fernet import Fernet, InvalidToken

from .config import settings


class SecretBox:
    def __init__(self, key: str):
        if not key:
            raise RuntimeError(
                "FGTMGR_MASTER_KEY is not set. Generate one with: "
                "python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'"
            )
        self._f = Fernet(key.encode())

    def encrypt(self, plaintext: str) -> str:
        return self._f.encrypt(plaintext.encode()).decode()

    def decrypt(self, token: str) -> str:
        try:
            return self._f.decrypt(token.encode()).decode()
        except InvalidToken as exc:  # wrong master key or tampered row
            raise RuntimeError("Could not decrypt secret: master key mismatch?") from exc


_box: SecretBox | None = None


def box() -> SecretBox:
    global _box
    if _box is None:
        _box = SecretBox(settings.master_key)
    return _box


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt_b64, digest_b64 = stored.split("$")
    except ValueError:
        return False
    digest = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64), n=2**14, r=8, p=1)
    return hmac.compare_digest(digest, base64.b64decode(digest_b64))
