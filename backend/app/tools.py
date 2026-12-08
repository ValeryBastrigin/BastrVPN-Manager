"""CLI-утилиты: генерация секретов и хешей пароля.

  python -m app.tools genkeys
  python -m app.tools genhash <пароль>
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import sys

from .security import hash_password


def genkeys() -> None:
    secret = secrets.token_urlsafe(48)
    fernet = base64.urlsafe_b64encode(hashlib.sha256(
        f"fernet:{secret}".encode()).digest()).decode()
    print("SECRET_KEY=" + secret)
    print("FERNET_KEY=" + fernet)


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 1
    command = argv[0]
    if command == "genkeys":
        genkeys()
        return 0
    if command == "genhash":
        if len(argv) < 2:
            print("использование: python -m app.tools genhash <пароль>")
            return 1
        print("ADMIN_PASSWORD_HASH=" + hash_password(argv[1]))
        return 0
    print(f"неизвестная команда: {command}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
