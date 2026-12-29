# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS builder

RUN apk add --no-cache git ca-certificates tzdata

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY VERSION assets.go ./
COPY skills ./skills
COPY prompts ./prompts
COPY cmd ./cmd
COPY internal ./internal

ARG VERSION=dev
ARG GIT_COMMIT=unknown
ARG BUILD_DATE=unknown

RUN set -eux; \
    ver="${VERSION}"; \
    if [ "${ver}" = "dev" ] && [ -f VERSION ]; then ver="$(tr -d '[:space:]' < VERSION)"; fi; \
    CGO_ENABLED=0 GOOS=linux go build \
      -trimpath \
      -ldflags="-s -w \
        -X 'dynatrace-account-mcp/internal/version.Version=${ver}' \
        -X 'dynatrace-account-mcp/internal/version.GitCommit=${GIT_COMMIT}' \
        -X 'dynatrace-account-mcp/internal/version.BuildDate=${BUILD_DATE}'" \
      -o /out/dynatrace-account-mcp ./cmd/server

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -g 65532 -S mcp && \
    adduser -u 65532 -S -G mcp -H -s /sbin/nologin mcp

WORKDIR /app
COPY --from=builder /out/dynatrace-account-mcp /usr/local/bin/dynatrace-account-mcp
COPY profiles /app/profiles
COPY config.yaml /app/config.yaml

USER 65532:65532
EXPOSE 8080

LABEL org.opencontainers.image.title="dynatrace-account-mcp" \
      org.opencontainers.image.description="Dynatrace Account Management MCP Server"

ENTRYPOINT ["/usr/local/bin/dynatrace-account-mcp"]
