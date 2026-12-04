# SPDX-License-Identifier: GPL-3.0-only
FROM --platform=$BUILDPLATFORM node:22-alpine AS builder

WORKDIR /build
COPY .npmrc package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY index.html tsconfig.json vite.config.ts tailwind.config.js postcss.config.js ./
COPY src ./src
RUN npm run build

FROM nginx:1.27-alpine AS runtime

ARG BUILD_DATE="unknown"
ARG VERSION="0.1.0"
LABEL org.opencontainers.image.title="HostGrid Operations Console" \
      org.opencontainers.image.description="WCAG 2.1 AA React/TS operations dashboard over hardened OSHP Nginx proxy." \
      org.opencontainers.image.source="https://github.com/tecno-consultores/HostGrid" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}"

COPY nginx.conf /etc/nginx/conf.d/default.conf.reference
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

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
