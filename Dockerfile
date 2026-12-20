FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SCOUT_DATA_DIR=/data

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 scout \
    && mkdir -p /data \
    && chown -R scout:scout /data

USER scout

VOLUME ["/data"]
EXPOSE 8765

CMD ["scout", "serve", "--host", "0.0.0.0", "--port", "8765"]
