# syntax=docker/dockerfile:1

# Base images are pinned to multi-arch index digests for reproducible builds.
# python:3.12-slim (3.12.16-slim-trixie)
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS builder

# uv:0.13.13 (matches the uv version used to maintain uv.lock)
COPY --from=ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv

WORKDIR /app

# Install locked runtime dependencies in a separate layer so source edits do
# not invalidate the dependency cache.
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-dev --no-install-project

COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SCOUT_DATA_DIR=/data \
    HOME=/home/scout \
    PATH="/app/.venv/bin:$PATH"

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin scout \
    && install -d -o scout -g scout -m 0700 /data

WORKDIR /app

COPY --from=builder --chown=scout:scout /app/.venv /app/.venv

USER scout

VOLUME ["/data"]
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/health', timeout=4)"]

# Remote UI access is opt-in: set SCOUT_ALLOW_REMOTE_UI=1 or pass
# --allow-remote-ui explicitly (the UI injects the local owner token into pages).
CMD ["scout", "serve", "--host", "0.0.0.0", "--port", "8765"]
