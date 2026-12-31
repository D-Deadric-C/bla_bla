"""Everything JWT- and password-related lives here."""
from datetime import datetime, timedelta, timezone

import jwt  # PyJWT
from pwdlib import PasswordHash

from app.config import settings

# Argon2 hashing. Never store plain passwords.
password_hash = PasswordHash.recommended()


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    return password_hash.verify(password, hashed)


def _create_token(subject: str, token_type: str, expires: timedelta) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,          # who the token is about (username)
        "type": token_type,      # "access" or "refresh", so one can't pose as the other
        "iat": now,              # issued at
        "exp": now + expires,    # expiry: PyJWT checks this automatically on decode
    }
    # The signature is computed from header + payload + SECRET_KEY.
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_access_token(username: str) -> str:
    return _create_token(username, "access", timedelta(minutes=settings.ACCESS_TOKEN_MINUTES))


def create_refresh_token(username: str) -> str:
    return _create_token(username, "refresh", timedelta(days=settings.REFRESH_TOKEN_DAYS))


def decode_token(token: str, expected_type: str) -> str:
    """Return the username if the token is valid, else raise jwt.PyJWTError."""
    payload = jwt.decode(
        token,
        settings.SECRET_KEY,
        # ALWAYS pass a fixed algorithm list. Never trust the token's own header.
        algorithms=[settings.ALGORITHM],
        options={"require": ["exp", "sub", "type"]},
    )
    if payload["type"] != expected_type:
        raise jwt.InvalidTokenError("wrong token type")
    return payload["sub"]
