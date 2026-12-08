"""Конфигурация приложения: читается из окружения и .env в корне проекта."""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent


def _load_dotenv(path: Path) -> None:
    """Минимальный парсер .env (без внешних зависимостей)."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_dotenv(BASE_DIR / ".env")


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    def __init__(self) -> None:
        self.base_dir = BASE_DIR
        self.admin_username = os.getenv("ADMIN_USERNAME", "admin")
        self.admin_password = os.getenv("ADMIN_PASSWORD", "")
        self.admin_password_hash = os.getenv("ADMIN_PASSWORD_HASH", "")
        self.secret_key = os.getenv("SECRET_KEY", "dev-secret-change-me")
        self.fernet_key = os.getenv("FERNET_KEY", "") or self._derive_fernet(self.secret_key)
        self.database_url = os.getenv("DATABASE_URL", "sqlite:///./data/panel.db")
        self.data_dir = Path(os.getenv("DATA_DIR", "./data"))
        self.host = os.getenv("HOST", "127.0.0.1")
        self.port = int(os.getenv("PORT", "8080"))
        self.cookie_secure = _as_bool(os.getenv("COOKIE_SECURE"), False)
        self.session_ttl_hours = int(os.getenv("SESSION_TTL_HOURS", "12"))
        self.xray_bin = os.getenv("XRAY_BIN", "").strip()
        self.frontend_dist = self.base_dir / "frontend" / "dist"

    @staticmethod
    def _derive_fernet(secret: str) -> str:
        digest = hashlib.sha256(f"fernet:{secret}".encode()).digest()
        return base64.urlsafe_b64encode(digest).decode()

    @property
    def session_ttl_seconds(self) -> int:
        return self.session_ttl_hours * 3600


config = Config()
