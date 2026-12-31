FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder


WORKDIR /app

#ENV GO111MODULE=on \
#    GOPROXY=https://goproxy.cn,direct

COPY . .
RUN go env -w GOPROXY=https://goproxy.cn,direct
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -extldflags=-static" -o main .


FROM alpine:3

LABEL Author=Koalr(https://github.com/zema1)

RUN apk add --update tzdata && \
    cp /usr/share/zoneinfo/Asia/Shanghai /etc/localtime && \
    echo "Asia/Shanghai" > /etc/timezone && \
    apk del tzdata && \
    rm -rf /var/cache/apk/*

WORKDIR /app

COPY --from=builder /app/main /app/main

ENV DINGDING_ACCESS_TOKEN="" DINGDING_SECRET="" WECHATWORK_KEY="" BARK_URL="" INTERVAL=30m
ENV WATCHVULN_HEALTH_FILE=/tmp/watchvuln-health.json
HEALTHCHECK --interval=1m --timeout=5s --start-period=5m --retries=3 CMD ["/app/main", "--healthcheck"]
ENTRYPOINT ["/app/main"]
