FROM node:22-alpine AS ui-builder
WORKDIR /app/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ .
RUN npm run typecheck
RUN npm run build

FROM golang:1.27.4-alpine AS builder

WORKDIR /app

RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Copy built UI from ui-builder stage
COPY --from=ui-builder /app/ui/dist ./ui/dist

# Build from ./cmd/mw-cp (not root) with CGO_ENABLED=0
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /mw-cp ./cmd/mw-cp

FROM debian:12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    tzdata \
    git \
    openssh-client \
    docker.io \
    docker-compose-plugin \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /mw-cp /usr/local/bin/mw-cp
COPY --from=builder /app/ui ./ui

# Symlink mwctl -> mw-cp
RUN ln -sf /usr/local/bin/mw-cp /usr/local/bin/mwctl

EXPOSE 4440

HEALTHCHECK --interval=10s --timeout=5s --retries=3 --start-period=10s \
    CMD curl -fsS http://127.0.0.1:4440/healthz >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/mw-cp"]
CMD ["serve"]
