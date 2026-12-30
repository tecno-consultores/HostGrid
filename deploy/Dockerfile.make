FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

RUN apk upgrade --no-cache \
    && apk add --no-cache make bash git \
    && addgroup -S -g 10001 hostgrid \
    && adduser -S -u 10001 -G hostgrid -H -s /sbin/nologin hostgrid

USER 10001:10001
ENTRYPOINT ["make"]
