FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab

RUN apk add --no-cache make bash git \
    && addgroup -S -g 10001 hostgrid \
    && adduser -S -u 10001 -G hostgrid -H -s /sbin/nologin hostgrid

USER 10001:10001
ENTRYPOINT ["make"]
