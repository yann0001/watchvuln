FROM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS builder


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
