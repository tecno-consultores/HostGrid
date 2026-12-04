# SPDX-License-Identifier: GPL-3.0-only
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder

ARG TARGETARCH
ARG VERSION="0.2.0"

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH}" go build -mod=readonly -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/hostgrid-relay ./cmd/hostgrid-relay

FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab AS runtime

ARG BUILD_DATE="unknown"
ARG VERSION="0.2.0"
LABEL org.opencontainers.image.title="HostGrid DMZ Relay" \
      org.opencontainers.image.description="Zero-dependency Go TLS 1.3/mTLS reverse proxy & SHA-256 verified bundle cache." \
      org.opencontainers.image.source="https://github.com/tecno-consultores/HostGrid" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}"

RUN addgroup -S -g 10001 hostgrid \
    && adduser -S -u 10001 -G hostgrid -H -s /sbin/nologin hostgrid \
    && mkdir -p /var/cache/hostgrid-relay \
    && chown -R hostgrid:hostgrid /var/cache/hostgrid-relay

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/hostgrid-relay /usr/local/bin/hostgrid-relay

USER 10001:10001
EXPOSE 8443

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=5 CMD ["/usr/local/bin/hostgrid-relay", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/hostgrid-relay"]
