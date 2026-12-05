# mw-cp — Go control plane for MoonWitness PaaS deployment and mesh operations.

**Repository:** [`A-L-L-A-H/mw-cp`](https://github.com/A-L-L-A-H/mw-cp) · **Stack:** Go 1.24 · CGO-free SQLite

## What it does

Provides deployment orchestration, Git builds, Caddy routing, A2A/mesh coordination, ISP controls, and an embedded UI.

## Quick Start: Minimal VPS Install (PaaS MVP)

> Deploy a production-ready, Coolify-like PaaS on a fresh Linux VPS in ~2 minutes.

### Prerequisites

- Fresh Ubuntu 22.04+/Debian 12+ VPS with root/sudo access
- Domain name with DNS pointed to the VPS:
  ```
  A     @          → <VPS_PUBLIC_IP>
  CNAME *          → @
  ```

### One-Command Install

```bash
curl -fsSL https://raw.githubusercontent.com/A-L-L-A-H/mw-stack/main/scripts/ops/deploy-paas-mvp.sh | \
  bash -s -- --domain apps.example.com --email ops@example.com
```

Replace `apps.example.com` with your base domain and `ops@example.com` with your ACME email.

### What Gets Installed

| Service | Purpose |
|---------|---------|
| `mw-cp` | Control Plane + Web Console (port 4440) |
| `mw-rid` | Sovereign OIDC Identity Provider (port 4480) |
| `postgres` | PostgreSQL 16 (port 5432) |
| `caddy` | Automatic HTTPS reverse proxy (ports 80/443) |
| `docker-socket-proxy` | Hardened Docker socket access |

### Post-Install

1. **Open:** `https://paas.apps.example.com` (first visit → create owner account)
2. **Deploy apps:** Docker image, Git repo, Compose stack, or one-click Templates
3. **Manage:** `mwctl status`, `mwctl backup-all`, `mwctl rotate-keys`

### Manual Install (Development)

```bash
# Via npm wrappers (recommended)
npm install
npm run dev

# Or directly with Go
CGO_ENABLED=0 go build -o control-plane .
./control-plane
```

## Verify

```bash
npm run fmt
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -count=1 ./...
```

## Configuration

- **Port:** 3003 (standalone) / 4440 (in mw-stack)
- **Key configuration:** `MW_CONTROL_PLANE_ADDR`

```bash
docker build -t ghcr.io/a-l-l-a-h/mw-cp:latest .
docker run --rm -p 3003:3003 ghcr.io/a-l-l-a-h/mw-cp:latest
npm run docker:build
```

## Notes

The control plane port is private by default; expose it only through the mesh or an authenticated edge.
