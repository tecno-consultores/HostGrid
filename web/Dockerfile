# SPDX-License-Identifier: GPL-3.0-only
FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS builder

WORKDIR /build
COPY .npmrc package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY index.html tsconfig.json vite.config.ts tailwind.config.js postcss.config.js ./
COPY src ./src
RUN npm run build

FROM nginx:1.30-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce AS runtime

ARG BUILD_DATE="unknown"
ARG VERSION="0.3.0"
LABEL org.opencontainers.image.title="HostGrid Operations Console" \
      org.opencontainers.image.description="WCAG 2.2 AA React/TS operations dashboard over hardened OSHP Nginx proxy." \
      org.opencontainers.image.source="https://github.com/tecno-consultores/HostGrid" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}"

COPY --chmod=0755 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY --from=builder /build/dist /usr/share/nginx/html

RUN apk upgrade --no-cache \
    && rm -f /etc/nginx/conf.d/default.conf \
    && sed -i '/^user /d' /etc/nginx/nginx.conf \
    && sed -i 's|^pid .*;|pid /tmp/nginx.pid;|' /etc/nginx/nginx.conf \
    && sed -i 's|include /etc/nginx/conf.d/\*.conf;|include /tmp/nginx-default.conf;|' /etc/nginx/nginx.conf \
    && chown -R 101:101 /usr/share/nginx/html /etc/nginx/conf.d

USER 101:101
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=5 CMD ["wget", "-qO-", "http://127.0.0.1:8080/healthz"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
