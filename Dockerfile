# syntax=docker/dockerfile:1.10
# Multi-stage build for AETHERION. Targets:
#   aetherd      control plane (API + console + workflow engine)
#   aeth-worker  execution plane (no database access)
#   aeth         CLI
ARG GO_VERSION=1.26
ARG NODE_VERSION=22

FROM node:${NODE_VERSION}-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM golang:${GO_VERSION}-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG VERSION=0.1.0-dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -ldflags "-s -w -X github.com/aetherion/aetherion/internal/api.Version=${VERSION}" -o /out/aetherd ./cmd/aetherd && \
    go build -ldflags "-s -w" -o /out/aeth-worker ./cmd/aeth-worker && \
    go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/aeth ./cmd/aeth

FROM gcr.io/distroless/static-debian12:nonroot AS aetherd
COPY --from=build /out/aetherd /usr/local/bin/aetherd
COPY --from=web /src/web/dist /srv/web
ENV AETHER_WEB_DIR=/srv/web AETHER_BLOB_DIR=/var/lib/aetherion/blobs AETHER_LISTEN=:8080
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/aetherd"]

FROM gcr.io/distroless/static-debian12:nonroot AS aeth-worker
COPY --from=build /out/aeth-worker /usr/local/bin/aeth-worker
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/aeth-worker"]

FROM gcr.io/distroless/static-debian12:nonroot AS aeth
COPY --from=build /out/aeth /usr/local/bin/aeth
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/aeth"]
