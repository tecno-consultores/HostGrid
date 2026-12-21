# SPDX-License-Identifier: GPL-3.0-only
FROM ghcr.io/astral-sh/uv:0.13.15@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027 AS uvbin

FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_CACHE_DIR=/tmp/uv-cache \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON=/usr/local/bin/python3 \
    UV_PYTHON_DOWNLOADS=false

COPY --from=uvbin /uv /usr/local/bin/uv

WORKDIR /build
COPY pyproject.toml uv.lock ./
COPY app ./app
RUN uv sync --frozen --no-dev --no-editable --no-cache

FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc AS runtime

ARG BUILD_DATE="unknown"
ARG VERSION="0.3.0"
LABEL org.opencontainers.image.title="HostGrid Server (Control Plane)" \
      org.opencontainers.image.description="Offline-first Linux security control plane: distro-aware CVEs, drift, WORM audit & governed patching API." \
      org.opencontainers.image.source="https://github.com/tecno-consultores/HostGrid" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    HOME="/tmp"

RUN apk upgrade --no-cache \
    && addgroup -S -g 10001 hostgrid \
    && adduser -S -u 10001 -G hostgrid -h /tmp -H -s /sbin/nologin hostgrid \
    && mkdir -p /var/lib/hostgrid/bundles /var/lib/hostgrid/cve-cache \
    && chown -R hostgrid:hostgrid /var/lib/hostgrid

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./
COPY --chmod=0755 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

USER 10001:10001
EXPOSE 8000 8443

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=5 CMD ["python3", "-m", "app.healthcheck"]

CMD ["/usr/local/bin/docker-entrypoint.sh"]
