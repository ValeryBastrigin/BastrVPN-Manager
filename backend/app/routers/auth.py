"""Вход/выход и проверка сессии."""
from __future__ import annotations

import time
from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from ..config import config
from ..deps import COOKIE_NAME, client_ip, get_current_admin
from ..security import create_token, verify_admin

router = APIRouter(prefix="/api/auth", tags=["auth"])
_attempts: dict[str, list[float]] = defaultdict(list)
_WINDOW = 300.0
_MAX_ATTEMPTS = 10


class LoginIn(BaseModel):
    username: str
    password: str


def _check_rate(ip: str) -> None:
    now = time.time()
    recent = [stamp for stamp in _attempts[ip] if now - stamp < _WINDOW]
    _attempts[ip] = recent
    if len(recent) >= _MAX_ATTEMPTS:
        raise HTTPException(status_code=429, detail="Слишком много попыток, подождите 5 минут")


@router.post("/login")
async def login(payload: LoginIn, request: Request, response: Response) -> dict:
    ip = client_ip(request)
    _check_rate(ip)
    if not verify_admin(payload.username, payload.password):
        _attempts[ip].append(time.time())
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    token = create_token(payload.username)
    response.set_cookie(
        COOKIE_NAME, token, httponly=True, samesite="lax",
        secure=config.cookie_secure, max_age=config.session_ttl_seconds, path="/",
    )
    return {"ok": True, "username": payload.username}


@router.post("/logout")
async def logout(response: Response) -> dict:
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"ok": True}


@router.get("/me")
async def me(admin: str = Depends(get_current_admin)) -> dict:
    return {"username": admin}
