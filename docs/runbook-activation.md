# MoonWitness Control Plane — Operator Runbook: v2.1 Activation

> **Single origin:** `:4440` serves all routes (`/`, `/api/*`, `/paas/*`, `/health*`).
> **Legacy seam:** `MW_ENABLE_V21_ACTIVATION=off` (or unset) → byte-identical `legacy.Serve()`.

---

## 1. Feature Flag Matrix

| Flag | Default | Gates | Notes |
|------|---------|-------|-------|
| `MW_ENABLE_V21_ACTIVATION` | `off` | All v2.1 routes (`/api/*`, `/paas/caddy/ask/*`, `/`), activation endpoints, evidence writes, SPA fallback, Caddy reconciliation | **Master switch**. When `off`, `serve` behaves byte-identically to `legacy.Serve()`. |
| `MW_ENABLE_DYNAMIC_CADDY` | `off` | `NewCaddyAskHandler` wiring, Ent-backed `CaddyDomainLookup`, route reconciliation (startup + runtime), revoked-domain removal | Requires `MW_ENABLE_V21_ACTIVATION=on`. No effect alone. |
| `MW_ENABLE_MWUI_EMBEDDED` | `off` | Embedded React SPA at `/`, `index.html` no-store, `/assets/*` immutable, SPA fallback for unknown GET paths | Requires `MW_ENABLE_V21_ACTIVATION=on`. No effect alone. |

### Precedence (highest → lowest)

1. `MW_ENABLE_V21_ACTIVATION=off` → **all v2.1 features off** (legacy-only), regardless of other flags.
2. `MW_ENABLE_V21_ACTIVATION=on` + `MW_ENABLE_DYNAMIC_CADDY=off` → Caddy ask route stays at **permissive placeholder** (`allow: true`); no DB lookup, no reconciliation.
3. `MW_ENABLE_V21_ACTIVATION=on` + `MW_ENABLE_MWUI_EMBEDDED=off` → `/` returns 404 (or legacy HTML if `MW_LEGACY_UI_FALLBACK=1` is configured separately); no SPA, no embedded assets.
4. All three `on` → full v2.1 activation path.

### Flag Matrix Quick Reference

| `MW_ENABLE_V21_ACTIVATION` | `MW_ENABLE_DYNAMIC_CADDY` | `MW_ENABLE_MWUI_EMBEDDED` | Result |
|----------------------------|---------------------------|---------------------------|--------|
| off | any | any | **Legacy only** — byte-identical to current `serve`. |
| on | off | off | v2.1 API routes active; Caddy ask = permissive placeholder; no SPA. |
| on | on | off | v2.1 API + real Caddy ask (DB-backed, reconciled); no SPA. |
| on | off | on | **Invalid** — UI requires V21 flag (enforced at startup). |
| on | on | on | **Full v2.1** — API, Caddy, SPA all active. |

### Environment Parsing (from `cmd/mw-cp/main.go:15-22`)

```go
func v21Enabled() bool {
    switch strings.ToLower(strings.TrimSpace(os.Getenv("MW_ENABLE_V21_ACTIVATION"))) {
    case "on", "1", "true", "yes":
        return true
    default:
        return false
    }
}
```

**Accepted truthy values:** `on`, `1`, `true`, `yes` (case-insensitive, trimmed). Everything else = `off`.

---

## 2. Startup Verification

### 2.1 Legacy Mode (`MW_ENABLE_V21_ACTIVATION=off` or unset)

```bash
# No flags set — must match current production byte-for-byte
MW_ENABLE_V21_ACTIVATION=off mw-cp serve

# Or simply:
mw-cp serve
```

**Expected:**
- Starts `legacy.Serve()` directly (bypasses Cobra, `internal/app`, `config.Load()`)
- Single HTTP server on configured port (default `:4440` from legacy config)
- All legacy routes functional (`/`, `/api/*`, `/paas/*`, etc.)
- `GET /healthz` returns 200 (Docker healthcheck target)

**Verification checklist:**
- [ ] Process starts without config-load errors
- [ ] `curl -fsS http://127.0.0.1:4440/healthz` → 200
- [ ] `curl -fsS http://127.0.0.1:4440/` → legacy UI HTML (or legacy API response)
- [ ] No v2.1 routes (`/api/auth/status`, `/api/status`, etc.) respond

### 2.2 v2.1 Mode — API Only (`MW_ENABLE_V21_ACTIVATION=on`, others off)

```bash
MW_ENABLE_V21_ACTIVATION=on \
MW_ENABLE_DYNAMIC_CADDY=off \
MW_ENABLE_MWUI_EMBEDDED=off \
mw-cp serve
```

**Expected:**
- Goes through Cobra → `config.Load()` → `app.New()` → `app.Run(ctx)`
- Single mux on `:4440` (or `--addr` override)
- v2.1 API routes active: `/api/auth/status`, `/api/auth/setup`, `/api/auth/login`, `/api/auth/logout`, `/api/status`, `/api/apps`, `/api/domains`, `/api/health`, `/api/rollback`
- Caddy ask route: **permissive placeholder** → `GET /paas/caddy/ask/{token}` returns `{"allow":true}`
- `/` → 404 (no SPA, no legacy fallback unless `MW_LEGACY_UI_FALLBACK=1`)
- `/assets/*` → 404
- Evidence events written on setup/deploy/rollback

**Verification checklist:**
- [ ] `curl -fsS http://127.0.0.1:4440/api/auth/status` → `{"setupRequired":true,"version":"v2.1.0",...}`
- [ ] `curl -fsS http://127.0.0.1:4440/api/health` → `{"status":"healthy",...}`
- [ ] `curl -fsS http://127.0.0.1:4440/paas/caddy/ask/test-token` → `{"allow":true}`
- [ ] `curl -fsS http://127.0.0.1:4440/` → 404
- [ ] `curl -fsS http://127.0.0.1:4440/assets/main.js` → 404
- [ ] Database migration applied (Ent schema up-to-date)
- [ ] Structured logs show `v2.1 activation enabled` at startup

### 2.3 v2.1 Mode — API + Dynamic Caddy (`MW_ENABLE_DYNAMIC_CADDY=on`)

```bash
MW_ENABLE_V21_ACTIVATION=on \
MW_ENABLE_DYNAMIC_CADDY=on \
MW_ENABLE_MWUI_EMBEDDED=off \
mw-cp serve
```

**Expected:**
- Caddy ask handler replaced with `NewCaddyAskHandler` (Ent-backed lookup)
- **Fail-closed**: any error (DB down, domain not verified, subnet mismatch) → 403 `{"error":"domain not allowed"}`
- Startup: loads all verified `CustomDomain` entities into allowlist (or per-request lookup)
- Runtime: domain transitions to `verified` → immediately allowed; `failed`/`expired`/deleted → immediately denied

**Verification checklist:**
- [ ] `curl -fsS http://127.0.0.1:4440/paas/caddy/ask/verified-domain-token` → 200 `{"allow":true}` (if domain exists & verified)
- [ ] `curl -fsS http://127.0.0.1:4440/paas/caddy/ask/unknown-token` → 403 `{"error":"domain not allowed"}`
- [ ] DB connectivity required for Caddy ask route
- [ ] Logs show `caddy reconciliation` activity on domain status changes

### 2.4 v2.1 Mode — Full (`MW_ENABLE_MWUI_EMBEDDED=on`)

```bash
MW_ENABLE_V21_ACTIVATION=on \
MW_ENABLE_DYNAMIC_CADDY=on \
MW_ENABLE_MWUI_EMBEDDED=on \
mw-cp serve
```

**Expected:**
- React SPA embedded via `//go:embed all:dist` from `internal/ui/embed.go`
- `GET /` → `index.html` with `Cache-Control: no-store, must-revalidate`
- `GET /assets/*` (hashed filenames) → `Cache-Control: public, max-age=31536000, immutable`
- Unknown `GET <path>` (no API/route match) → **SPA fallback**: serve `index.html` (no-store)
- Only `GET`/`HEAD` get fallback; other methods → 404
- Build fails if `ui/dist` missing (enforced by `go:embed`)

**Verification checklist:**
- [ ] `curl -fsS -I http://127.0.0.1:4440/` → `Cache-Control: no-store, must-revalidate`
- [ ] `curl -fsS http://127.0.0.1:4440/` → HTML contains React root (`<div id="root">`)
- [ ] `curl -fsS -I http://127.0.0.1:4440/assets/main-<hash>.js` → `Cache-Control: public, max-age=31536000, immutable`
- [ ] `curl -fsS http://127.0.0.1:4440/unknown-path` → returns `index.html` (SPA fallback)
- [ ] `curl -X POST http://127.0.0.1:4440/unknown-path` → 404 (no fallback for non-GET)
- [ ] Build succeeds with `go build ./cmd/mw-cp` (confirms `ui/dist` exists)

---

## 3. Setup (First-Run Onboarding)

### 3.1 Generate Setup Token

```bash
# On the server (or via admin CLI)
export MW_SETUP_TOKEN=$(openssl rand -hex 32)
echo "Setup token: $MW_SETUP_TOKEN"
# Store securely — token is single-use, expires per config (default 24h)
```

### 3.2 Run Setup via API

```bash
curl -X POST http://127.0.0.1:4440/api/auth/setup \
  -H "Content-Type: application/json" \
  -d '{
    "token": "'"$MW_SETUP_TOKEN"'",
    "name": "Admin User",
    "email": "admin@example.com",
    "password": "super-secure-password-123",
    "ridSubject": "oidc-subject-if-any"
  }'
```

**Response 201:**
```json
{
  "viewer": {
    "subject": "user_abc123",
    "tenantId": "tenant_xyz",
    "role": "owner",
    "authClass": "setup"
  },
  "sessionCookie": "mw_paas_session=<value>; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=43200"
}
```

**Sets cookies:**
- `mw_paas_session` — HttpOnly, Secure, SameSite=Lax, 12h
- `mw_csrf_token` — **NOT HttpOnly** (SPA must read), Secure, SameSite=Lax

### 3.3 Verify Setup Complete

```bash
# With session cookie
curl -b "mw_paas_session=<value>" http://127.0.0.1:4440/api/status
# → {"app":{...},"activation":{...},"setup":{"completed":true,"ownerEmail":"admin@example.com"}}

# Evidence event written:
# action=setup.complete, resource_type=user, resource_id=<user_id>
```

---

## 4. Deploy (App Lifecycle)

### 4.1 List Apps

```bash
curl -b "mw_paas_session=<value>" \
  -H "X-CSRF-Token: <csrf_from_cookie>" \
  http://127.0.0.1:4440/api/apps
```

### 4.2 Deploy New App

```bash
curl -X POST http://127.0.0.1:4440/api/apps \
  -b "mw_paas_session=<value>" \
  -H "X-CSRF-Token: <csrf_from_cookie>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "My App",
    "slug": "my-app",
    "image": "ghcr.io/owner/my-app:v1.2.3",
    "port": 8080,
    "env": { "ENV_VAR": "value" },
    "minInstances": 1
  }'
```

**Response 201:**
```json
{
  "app": { "id": "app_abc", "name": "My App", "slug": "my-app", "status": "deploying", ... },
  "deploymentId": "dep_xyz",
  "correlationId": "corr_123"
}
```

**Evidence event:** `action=app.deploy, resource_type=app, resource_id=app_abc, correlation_id=dep_xyz`

### 4.3 Monitor Deployment

```bash
# Poll /api/apps until status=running
curl -b "mw_paas_session=<value>" http://127.0.0.1:4440/api/apps
```

---

## 5. Domains & TLS

### 5.1 List Custom Domains

```bash
curl -b "mw_paas_session=<value>" http://127.0.0.1:4440/api/domains
```

### 5.2 Add Custom Domain (via UI or future API)

Domain verification methods: `dns` (CNAME/TXT), `http` (file), `email`.

### 5.3 Caddy Reconciliation (requires `MW_ENABLE_DYNAMIC_CADDY=on`)

| Event | Behavior |
|-------|----------|
| Domain status → `verified` | Immediately allowed on `/paas/caddy/ask/{token}` |
| Domain status → `failed` / `expired` / deleted | Immediately denied (403) on next request |
| Server restart | Allowlist rebuilt from DB; non-verified domains denied |
| DB error / lookup nil / subnet mismatch / token mismatch | **Fail-closed** → 403 `{"error":"domain not allowed"}` |

**No caching** of allow decisions beyond request scope.

### 5.4 TLS

- TLS termination handled by Caddy (external to mw-cp)
- mw-cp only serves HTTP on `:4440`
- Caddy asks mw-cp via `/paas/caddy/ask/{token}` for each request
- mw-cp responds `allow: true/false` based on verified domain state

---

## 6. Health & Observability

### 6.1 Liveness / Readiness (`GET /api/health`)

```bash
curl -fsS http://127.0.0.1:4440/api/health
```

**Response (always 200):**
```json
{
  "status": "healthy|degraded|unhealthy",
  "checks": {
    "database": "ok|fail",
    "docker": "ok|fail",
    "caddyReconcile": "ok|stale|fail"
  },
  "timestamp": "2026-12-05T12:00:00Z"
}
```

- **Liveness:** HTTP 200 always returned
- **Readiness:** `status` field (`healthy` = ready, `degraded`/`unhealthy` = not ready)

### 6.2 Aggregated Status (`GET /api/status`)

```bash
curl -b "mw_paas_session=<value>" http://127.0.0.1:4440/api/status
```

**Response:**
```json
{
  "app": {
    "version": "v2.1.0",
    "uptimeSeconds": 12345,
    "database": "connected",
    "docker": "reachable"
  },
  "activation": {
    "v21Enabled": true,
    "dynamicCaddyEnabled": true,
    "mwuiEmbeddedEnabled": true
  },
  "setup": { "completed": true, "ownerEmail": "admin@example.com" }
}
```

### 6.3 Docker Healthcheck (from Dockerfile)

```dockerfile
HEALTHCHECK --interval=10s --timeout=5s --retries=3 --start-period=10s \
  CMD curl -fsS http://127.0.0.1:4440/healthz >/dev/null 2>&1 || exit 1
```

- Targets legacy `/healthz` endpoint (works in both legacy and v2.1 modes)
- Adjust if v2.1 adds `/healthz` alias or use `/api/health`

---

## 7. Rollback Procedures

### 7.1 App Rollback (v2.1 API)

```bash
curl -X POST http://127.0.0.1:4440/api/rollback \
  -b "mw_paas_session=<value>" \
  -H "X-CSRF-Token: <csrf_from_cookie>" \
  -H "Content-Type: application/json" \
  -d '{
    "appId": "app_abc",
    "deploymentId": "dep_previous"  // optional; omit = previous deployment
  }'
```

**Response 200:**
```json
{
  "app": { "id": "app_abc", "status": "rolling_back", ... },
  "deploymentId": "dep_previous",
  "correlationId": "corr_rollback_123"
}
```

**Evidence event:** `action=app.rollback, resource_type=app, resource_id=app_abc, correlation_id=corr_rollback_123`

**Error codes:**
- `NOT_FOUND` (404) — app not found
- `INVALID_STATE` (409) — app not in rollbackable state
- `NO_PREVIOUS_DEPLOYMENT` (400) — no prior deployment to roll back to

### 7.2 Rollback to Legacy UI (Disable v2.1)

**Immediate (no restart):**
```bash
# Stop v2.1 process, restart with flags off
MW_ENABLE_V21_ACTIVATION=off mw-cp serve
```

**Docker (rolling):**
```bash
# Update container env, restart
docker compose up -d --force-recreate mw-cp
# With docker-compose.yml:
# environment:
#   - MW_ENABLE_V21_ACTIVATION=off
```

**Verification:**
- `curl /api/auth/status` → 404 (v2.1 routes gone)
- `curl /` → legacy UI HTML
- `curl /healthz` → 200
- All legacy routes functional byte-identically

### 7.3 Full App Rollback (Docker Image)

```bash
# Tag current as backup
docker tag mw-cp:latest mw-cp:backup-$(date +%s)

# Deploy previous known-good image
docker compose pull mw-cp  # if using registry
# OR
docker tag mw-cp:previous-good mw-cp:latest
docker compose up -d --force-recreate mw-cp
```

---

## 8. Evidence Events (Audit Trail)

Every activation action writes one `EvidenceEvent` row via Ent (schema: `ent/schema/evidenceevent.go`).

### 8.1 Event Schema

| Field | Type | Description |
|-------|------|-------------|
| `actor_subject` | string | Authenticated principal or `"system"` |
| `action` | string | One of: `setup.complete`, `app.deploy`, `domain.verify`, `app.rollback` |
| `resource_type` | string | `"user" \| "app" \| "custom_domain"` |
| `resource_id` | string | Entity ID |
| `correlation_id` | string | Request/deployment/domain ID for traceability |
| `config_diff` | JSON (optional) | Before/after for mutations |
| `payload` | JSON (optional) | Context for debugging |
| `signature` | string (optional) | HMAC over canonical JSON (future; empty for now) |
| `occurred_at` | time (immutable) | `time.Now().UTC()` |

### 8.2 Event Examples

**Setup Complete:**
```json
{
  "actor_subject": "user_abc123",
  "action": "setup.complete",
  "resource_type": "user",
  "resource_id": "user_abc123",
  "correlation_id": "req_setup_001",
  "config_diff": {},
  "payload": { "email": "admin@example.com", "ridSubject": "oidc-sub" },
  "occurred_at": "2026-12-05T12:00:00Z"
}
```

**App Deploy:**
```json
{
  "actor_subject": "user_abc123",
  "action": "app.deploy",
  "resource_type": "app",
  "resource_id": "app_xyz",
  "correlation_id": "dep_123",
  "config_diff": { "image": "ghcr.io/owner/app:v1.2.3", "port": 8080, "minInstances": 1 },
  "payload": { "name": "My App", "slug": "my-app" },
  "occurred_at": "2026-12-05T12:05:00Z"
}
```

**Domain Verify:**
```json
{
  "actor_subject": "system",
  "action": "domain.verify",
  "resource_type": "custom_domain",
  "resource_id": "domain_789",
  "correlation_id": "domain_789",
  "config_diff": { "method": "dns", "status": "verified" },
  "payload": { "domain": "app.example.com", "appId": "app_xyz" },
  "occurred_at": "2026-12-05T12:10:00Z"
}
```

**App Rollback:**
```json
{
  "actor_subject": "user_abc123",
  "action": "app.rollback",
  "resource_type": "app",
  "resource_id": "app_xyz",
  "correlation_id": "corr_rollback_456",
  "config_diff": { "fromDeployment": "dep_123", "toDeployment": "dep_122" },
  "payload": { "appId": "app_xyz" },
  "occurred_at": "2026-12-05T12:15:00Z"
}
```

### 8.3 Query Evidence Events

```bash
# Via Ent CLI or direct DB query
# Example: all events for an app
SELECT * FROM evidence_events WHERE resource_type = 'app' AND resource_id = 'app_xyz' ORDER BY occurred_at DESC;
```

---

## 9. Failure Modes & Mitigations

| Failure Mode | Symptoms | Detection | Mitigation |
|--------------|----------|-----------|------------|
| **Master flag off but v2.1 code runs** | Legacy routes broken, 404s on known paths | `/healthz` fails, legacy UI missing | Verify `v21Enabled()` returns `false`; check env parsing in `main.go:15-22` |
| **`MW_ENABLE_MWUI_EMBEDDED=on` without V21** | Build fails (go:embed) or panic at startup | Compile error: `pattern ui/dist: no matching files found` | Enforce startup validation: `MWUI_EMBEDDED` requires `V21_ACTIVATION=on` |
| **Caddy ask DB lookup fails** | All domains return 403 `domain not allowed` | `/api/health` shows `caddyReconcile: fail`, logs show DB errors | Check DB connectivity; verify `CustomDomain` entities have `status=verified`; fail-closed is intentional |
| **SPA fallback serves index.html for API routes** | API returns HTML instead of JSON | `curl /api/status` returns HTML | Verify route registration order: API routes registered before SPA fallback in `DefaultRoutes()` |
| **CSRF token missing on mutations** | 403 `CSRF_INVALID` on POST/PUT/PATCH/DELETE | Browser console shows missing `X-CSRF-Token` header | SPA must read `mw_csrf_token` cookie (NOT HttpOnly) and send as `X-CSRF-Token` header |
| **Setup token expired/used** | `SETUP_CLOSED` (403) or `INVALID_TOKEN` (400) | Setup API returns error codes | Generate new token via `openssl rand -hex 32`, update `MW_SETUP_TOKEN`, restart |
| **Database migration pending** | `config.Load()` fails, `app.New()` fails | Startup logs show migration error | Run `go run -tags=migrate ./cmd/migrate` or ensure Ent auto-migration enabled |
| **Docker socket unreachable** | `/api/health` shows `docker: fail`, deploy fails | `docker version` fails in container | Ensure `docker.sock` mounted: `-v /var/run/docker.sock:/var/run/docker.sock` |
| **Port conflict on :4440** | `listen tcp :4440: bind: address already in use` | Startup fails immediately | Stop conflicting process or use `--addr :<other>` |
| **Ent schema drift** | Query errors, missing columns | Logs show SQL errors on startup | Run `go generate ./ent` and `go run -tags=migrate ./cmd/migrate` |

---

## 10. Local Docker Rehearsal Commands

### 10.1 Build Image

```bash
# From repo root (z:\RZ\repository\ecosystem\A-L-L-A-H\mw-cp)
docker build -t mw-cp:local .
```

### 10.2 Run Legacy Mode (Baseline)

```bash
docker run --rm -d \
  --name mw-cp-legacy \
  -p 4440:4440 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v mw-cp-data:/app/data \
  mw-cp:local serve

# Verify
curl -fsS http://127.0.0.1:4440/healthz
curl -fsS http://127.0.0.1:4440/
docker logs mw-cp-legacy
docker stop mw-cp-legacy
```

### 10.3 Run v2.1 API Only

```bash
docker run --rm -d \
  --name mw-cp-v21-api \
  -p 4440:4440 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v mw-cp-data:/app/data \
  -e MW_ENABLE_V21_ACTIVATION=on \
  -e MW_ENABLE_DYNAMIC_CADDY=off \
  -e MW_ENABLE_MWUI_EMBEDDED=off \
  mw-cp:local serve

# Verify
curl -fsS http://127.0.0.1:4440/api/auth/status
curl -fsS http://127.0.0.1:4440/api/health
curl -fsS http://127.0.0.1:4440/paas/caddy/ask/test
curl -fsS http://127.0.0.1:4440/  # expect 404
docker logs mw-cp-v21-api
docker stop mw-cp-v21-api
```

### 10.4 Run v2.1 API + Dynamic Caddy

```bash
docker run --rm -d \
  --name mw-cp-v21-caddy \
  -p 4440:4440 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v mw-cp-data:/app/data \
  -e MW_ENABLE_V21_ACTIVATION=on \
  -e MW_ENABLE_DYNAMIC_CADDY=on \
  -e MW_ENABLE_MWUI_EMBEDDED=off \
  mw-cp:local serve

# Verify (requires verified domain in DB)
curl -fsS http://127.0.0.1:4440/paas/caddy/ask/<verified-token>
docker logs mw-cp-v21-caddy
docker stop mw-cp-v21-caddy
```

### 10.5 Run Full v2.1 (API + Caddy + SPA)

```bash
# Prerequisite: build UI first
cd ui && npm ci && npm run build  # outputs to ui/dist
cd ..

docker build -t mw-cp:local-full .  # rebuild to embed ui/dist

docker run --rm -d \
  --name mw-cp-v21-full \
  -p 4440:4440 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v mw-cp-data:/app/data \
  -e MW_ENABLE_V21_ACTIVATION=on \
  -e MW_ENABLE_DYNAMIC_CADDY=on \
  -e MW_ENABLE_MWUI_EMBEDDED=on \
  mw-cp:local-full serve

# Verify
curl -fsS -I http://127.0.0.1:4440/ | grep -i cache-control
curl -fsS http://127.0.0.1:4440/ | grep -c 'id="root"'
curl -fsS -I http://127.0.0.1:4440/assets/ | head -20
curl -fsS http://127.0.0.1:4440/unknown-path | grep -c 'id="root"'
curl -X POST http://127.0.0.1:4440/unknown-path  # expect 404
docker logs mw-cp-v21-full
docker stop mw-cp-v21-full
```

### 10.6 Docker Compose (Recommended for Rehearsal)

```yaml
# docker-compose.rehearsal.yml
version: '3.8'

services:
  mw-cp:
    build: .
    image: mw-cp:rehearsal
    container_name: mw-cp-rehearsal
    ports:
      - "4440:4440"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - mw-cp-data:/app/data
    environment:
      - MW_ENABLE_V21_ACTIVATION=on
      - MW_ENABLE_DYNAMIC_CADDY=on
      - MW_ENABLE_MWUI_EMBEDDED=on
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:4440/healthz"]
      interval: 10s
      timeout: 5s
      retries: 3
      start_period: 10s
    restart: unless-stopped

volumes:
  mw-cp-data:
```

```bash
# Build UI first
cd ui && npm ci && npm run build && cd ..

# Deploy
docker compose -f docker-compose.rehearsal.yml up -d --build

# Verify all endpoints
curl -fsS http://127.0.0.1:4440/api/auth/status
curl -fsS http://127.0.0.1:4440/api/health
curl -fsS http://127.0.0.1:4440/paas/caddy/ask/test
curl -fsS -I http://127.0.0.1:4440/ | grep -i cache-control
curl -fsS http://127.0.0.1:4440/ | grep 'id="root"'

# Tail logs
docker compose -f docker-compose.rehearsal.yml logs -f mw-cp

# Rollback to legacy
docker compose -f docker-compose.rehearsal.yml down
# Edit compose: set MW_ENABLE_V21_ACTIVATION=off
docker compose -f docker-compose.rehearsal.yml up -d
```

### 10.7 Cleanup

```bash
docker compose -f docker-compose.rehearsal.yml down -v
docker volume rm mw-cp-data  # warning: destroys database
docker image rm mw-cp:local mw-cp:local-full mw-cp:rehearsal
```

---

## 11. Quick Reference Card

```
┌─────────────────────────────────────────────────────────────────────┐
│                    MW-CP v2.1 ACTIVATION CHEAT SHEET                │
├─────────────────────────────────────────────────────────────────────┤
│ FLAGS                                                               │
│   MW_ENABLE_V21_ACTIVATION=on|off   (master)                        │
│   MW_ENABLE_DYNAMIC_CADDY=on|off    (requires V21=on)               │
│   MW_ENABLE_MWUI_EMBEDDED=on|off    (requires V21=on)               │
├─────────────────────────────────────────────────────────────────────┤
│ KEY ENDPOINTS                                                       │
│   GET  /api/auth/status       → setupRequired, version              │
│   POST /api/auth/setup        → first admin (needs MW_SETUP_TOKEN)  │
│   POST /api/auth/login        → session + CSRF cookie               │
│   GET  /api/status            → aggregated health + activation      │
│   GET  /api/apps              → list deployments                    │
│   POST /api/apps              → deploy (CSRF)                       │
│   GET  /api/domains           → custom domains                      │
│   GET  /api/health            → liveness/readiness (public)         │
│   POST /api/rollback          → app rollback (CSRF)                 │
│   GET  /paas/caddy/ask/{t}    → Caddy allow/deny                    │
│   GET  /                      → SPA (if embedded) or 404            │
├─────────────────────────────────────────────────────────────────────┤
│ COOKIES                                                             │
│   mw_paas_session  HttpOnly, Secure, SameSite=Lax, 12h              │
│   mw_csrf_token    NOT HttpOnly, Secure, SameSite=Lax               │
├─────────────────────────────────────────────────────────────────────┤
│ ROLLBACK TO LEGACY                                                  │
│   MW_ENABLE_V21_ACTIVATION=off mw-cp serve                          │
│   docker: env MW_ENABLE_V21_ACTIVATION=off → restart                │
├─────────────────────────────────────────────────────────────────────┤
│ HEALTHCHECK                                                         │
│   curl -fsS http://127.0.0.1:4440/healthz  (legacy)                 │
│   curl -fsS http://127.0.0.1:4440/api/health (v2.1)                 │
└─────────────────────────────────────────────────────────────────────┘
```

---

**End of Runbook.** This document covers flag matrix, startup verification (v2.1 off/on), setup, deploy, domains/TLS, health, rollback to legacy UI and app rollback, evidence events, failure modes, and local Docker rehearsal commands. No other files modified.