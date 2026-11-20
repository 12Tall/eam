"""Password hashing, session users, role checks and CSRF protection."""

from __future__ import annotations

import hmac
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import HTTPException, Request
from sqlmodel import Session, select

from .models import User
from .services import role_at_least

_ph = PasswordHasher()
_DUMMY_HASH = _ph.hash("dummy-password-for-timing")


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(stored: str, pw: str) -> bool:
    try:
        return _ph.verify(stored, pw)
    except (VerificationError, InvalidHashError):
        return False


def authenticate(s: Session, username: str, password: str) -> User | None:
    user = s.exec(select(User).where(User.username == username)).first()
    if user is None or user.disabled:
        verify_password(_DUMMY_HASH, password)  # keep timing similar for unknown users
        return None
    return user if verify_password(user.password_hash, password) else None


class LoginRequired(Exception):
    pass


def csrf_token(request: Request) -> str:
    tok = request.session.get("csrf")
    if not tok:
        tok = request.session["csrf"] = secrets.token_urlsafe(24)
    return tok


async def check_csrf(request: Request) -> None:
    expected = request.session.get("csrf", "")
    got = request.headers.get("X-CSRF-Token", "")
    if not got:
        form = await request.form()
        got = str(form.get("csrf", ""))
    if not expected or not hmac.compare_digest(expected, got):
        raise HTTPException(status_code=403, detail="CSRF check failed")


def current_user(request: Request) -> User:
    uid = request.session.get("uid")
    if uid is None:
        raise LoginRequired()
    with Session(request.app.state.engine) as s:
        user = s.get(User, uid)
    if user is None or user.disabled or request.session.get("pwv") != user.password_hash[-16:]:
        request.session.clear()
        raise LoginRequired()
    request.state.user = user
    return user


def require(role: str):
    def dep(request: Request) -> User:
        user = current_user(request)
        if not role_at_least(user.role, role):
            raise HTTPException(status_code=403, detail="insufficient role")
        return user
    return dep
