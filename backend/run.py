"""Запуск backend: python run.py (из папки backend)."""
import uvicorn

from app.config import config

if __name__ == "__main__":
    uvicorn.run("app.main:app", host=config.host, port=config.port, reload=False)
