FROM docker:27.5.1-cli

RUN apk add --no-cache make bash git \
    && addgroup -S -g 10001 hostgrid \
    && adduser -S -u 10001 -G hostgrid -H -s /sbin/nologin hostgrid

USER 10001:10001
ENTRYPOINT ["make"]
