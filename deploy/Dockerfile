FROM python:3.13-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --gid 10001 minusgateway \
    && useradd --uid 10001 --gid 10001 --home-dir /home/minusgateway --create-home --shell /usr/sbin/nologin minusgateway \
    && mkdir -p /opt/venv /build \
    && chown -R minusgateway:minusgateway /opt/venv /build

WORKDIR /build
COPY --chown=minusgateway:minusgateway pyproject.toml README.md LICENSE ./
COPY --chown=minusgateway:minusgateway minusgateway ./minusgateway

USER minusgateway
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir .

FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    GATEWAY_HOST="0.0.0.0" \
    GATEWAY_PORT="8000" \
    GATEWAY_SQLITE_PATH="/app/data/gateway_quotas.db"

RUN groupadd --gid 10001 minusgateway \
    && useradd --uid 10001 --gid 10001 --home-dir /home/minusgateway --create-home --shell /usr/sbin/nologin minusgateway \
    && mkdir -p /app/data \
    && chown -R minusgateway:minusgateway /app

COPY --from=builder --chown=minusgateway:minusgateway /opt/venv /opt/venv

WORKDIR /app
USER minusgateway

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=3).read()"]

CMD ["minusgateway", "serve", "--host", "0.0.0.0", "--port", "8000"]
