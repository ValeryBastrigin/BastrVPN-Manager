# syntax=docker/dockerfile:1

# ---------- 1. сборка фронтенда ----------
FROM node:22-alpine AS ui
WORKDIR /ui
ARG NPM_REGISTRY=https://registry.npmjs.org
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm install --no-audit --no-fund --registry=$NPM_REGISTRY
COPY frontend/ ./
RUN npm run build

# ---------- 2. runtime: Python + xray + curl ----------
FROM python:3.12-slim

ARG XRAY_VERSION=latest

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl unzip openssh-client tzdata \
    && rm -rf /var/lib/apt/lists/*

# xray-core нужен для настоящей туннельной проверки (режим tunnel)
RUN if [ "$XRAY_VERSION" = "latest" ]; then \
        URL="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip"; \
    else \
        URL="https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/Xray-linux-64.zip"; \
    fi \
    && curl -fsSL "$URL" -o /tmp/xray.zip \
    && unzip -q /tmp/xray.zip -d /usr/local/bin xray \
    && chmod +x /usr/local/bin/xray \
    && rm /tmp/xray.zip \
    && /usr/local/bin/xray version | head -1

WORKDIR /srv/backend
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ ./
COPY --from=ui /ui/dist /srv/frontend/dist

ENV HOST=0.0.0.0 \
    PORT=8080 \
    DATABASE_URL=sqlite:////srv/data/panel.db \
    DATA_DIR=/srv/data \
    XRAY_BIN=/usr/local/bin/xray

VOLUME ["/srv/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/api/health || exit 1

CMD ["python", "run.py"]
