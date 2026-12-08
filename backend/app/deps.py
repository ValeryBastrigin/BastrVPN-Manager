"""Зависимости FastAPI: текущий админ."""
from __future__ import annotations

from fastapi import HTTPException, Request, status

from .security import decode_token

COOKIE_NAME = "bstvpn_session"


def get_current_admin(request: Request) -> str:
    token = request.cookies.get(COOKIE_NAME, "")
    if not token:
        header = request.headers.get("Authorization", "")
        if header.lower().startswith("bearer "):
            token = header[7:].strip()
    payload = decode_token(token) if token else None
    if not payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Требуется авторизация")
    return str(payload.get("sub", "admin"))


def client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else ""
