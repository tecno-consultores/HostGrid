# SPDX-License-Identifier: GPL-3.0-only
FROM sinfallas/base-python-uv:3.15@sha256:74c174a5e7f7eaa76a37f76e299ef0262e072e2c892b15fd4b4273c6f7a6175d AS uvbin

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_CACHE_DIR=/tmp/uv-cache \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON=/usr/local/bin/python3 \
    UV_PYTHON_DOWNLOADS=false

COPY --from=uvbin /usr/local/bin/uv /usr/local/bin/uv

WORKDIR /build
COPY pyproject.toml uv.lock ./
COPY app ./app
RUN uv sync --frozen --no-dev --no-editable --no-cache

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime

ARG BUILD_DATE="unknown"
ARG VERSION="0.2.0"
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

RUN addgroup --system --gid 10001 hostgrid \
    && adduser --system --uid 10001 --ingroup hostgrid --home /tmp --no-create-home hostgrid \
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
