# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -ldflags "-s -w" -o /out/proxilite ./cmd/proxilite

FROM alpine:3.21
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 proxilite
COPY --from=builder /out/proxilite /usr/local/bin/proxilite

USER proxilite
WORKDIR /tmp

EXPOSE 8080 1080 8081
ENTRYPOINT ["/usr/local/bin/proxilite"]
