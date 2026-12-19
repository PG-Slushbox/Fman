"""Single GUI admin login (RBAC later: the User.role column is ready for it).

Sessions are a signed cookie. State-changing API calls must carry the
``X-FMan-Request: 1`` header, which a browser will not send cross-site without a
CORS preflight the server never grants: simple CSRF protection.
"""
from __future__ import annotations

from fastapi import Depends, HTTPException, Request
from itsdangerous import BadSignature, SignatureExpired, TimestampSigner
from sqlalchemy.orm import Session

from .config import settings
from .db import User, get_db

COOKIE = "fman_session"
_signer = TimestampSigner(settings.secret_key, salt="fman-session")


def make_session(user: User) -> str:
    return _signer.sign(f"{user.id}:{user.password_hash[-12:]}").decode()


def read_session(token: str | None, db: Session) -> User | None:
    if not token:
        return None
    try:
        raw = _signer.unsign(token, max_age=settings.session_hours * 3600).decode()
    except (BadSignature, SignatureExpired):
        return None
    uid, _, tail = raw.partition(":")
    user = db.get(User, int(uid)) if uid.isdigit() else None
    # A password change invalidates existing sessions.
    if user is None or user.password_hash[-12:] != tail:
        return None
    return user


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    user = read_session(request.cookies.get(COOKIE), db)
    if user is None:
        raise HTTPException(401, "not signed in")
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("X-FMan-Request") != "1":
        raise HTTPException(403, "missing X-FMan-Request header")
    return user
