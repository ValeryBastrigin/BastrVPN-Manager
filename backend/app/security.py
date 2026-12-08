"""Пароли, JWT-сессии и шифрование секретов в БД."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from cryptography.fernet import Fernet, InvalidToken

from .config import config

PBKDF2_ITERATIONS = 390_000
_ALGORITHM = "HS256"
_fernet = Fernet(config.fernet_key)


# --- пароли ---------------------------------------------------------------
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return "pbkdf2_sha256${}${}${}".format(
        PBKDF2_ITERATIONS,
        base64.b64encode(salt).decode(),
        base64.b64encode(dk).decode(),
    )


def verify_hash(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt_b64, dk_b64 = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), salt, int(iterations)
        )
        return hmac.compare_digest(expected, actual)
    except (ValueError, TypeError):
        return False


def verify_admin(username: str, password: str) -> bool:
    user_ok = hmac.compare_digest(username or "", config.admin_username)
    if config.admin_password_hash:
        pass_ok = verify_hash(password or "", config.admin_password_hash)
    else:
        pass_ok = hmac.compare_digest(password or "", config.admin_password)
    return user_ok and pass_ok


# --- сессии ---------------------------------------------------------------
def create_token(subject: str = "admin") -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=config.session_ttl_seconds)).timestamp()),
    }
    return jwt.encode(payload, config.secret_key, algorithm=_ALGORITHM)


def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, config.secret_key, algorithms=[_ALGORITHM])
    except jwt.PyJWTError:
        return None


# --- шифрование секретов --------------------------------------------------
def encrypt(value: str) -> str:
    if value == "":
        return ""
    return _fernet.encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    if not value:
        return ""
    try:
        return _fernet.decrypt(value.encode()).decode()
    except (InvalidToken, ValueError):
        return ""
