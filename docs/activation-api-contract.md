# MoonWitness v2.1 Activation API Contract

**Status:** Locked for parallel implementation (architect-2, app-wiring-builder-2, ui-page-builder-2, api-endpoint-builder)
**Scope:** 5-view activation flow (Setup, Status, Deploy, Domains, Health/Rollback) — single origin :4440

---

## 1. Feature Flags — Semantics, Defaults, Precedence

| Flag | Default | Gates | Notes |
|------|---------|-------|-------|
| `MW_ENABLE_V21_ACTIVATION` | `off` | All v2.1 routes (`/api/*`, `/paas/caddy/ask/*`, `/`), activation endpoints, evidence writes, SPA fallback, Caddy reconciliation | Master switch. When `off`, `serve` behaves byte-identically to `legacy.Serve()`. |
| `MW_ENABLE_DYNAMIC_CADDY` | `off` | `NewCaddyAskHandler` wiring in `DefaultRoutes()`, Ent-backed `CaddyDomainLookup`, route reconciliation (startup + runtime), revoked-domain removal | Requires `MW_ENABLE_V21_ACTIVATION=on`. No effect alone. |
| `MW_ENABLE_MWUI_EMBEDDED` | `off` | Embedded React SPA served at `/`, `index.html` no-store, `/assets/*` immutable, SPA fallback for unknown GET paths | Requires `MW_ENABLE_V21_ACTIVATION=on`. No effect alone. |

**Precedence rule (highest → lowest):**
1. `MW_ENABLE_V21_ACTIVATION=off` → **all v2.1 features off** (legacy-only), regardless of other flags.
2. `MW_ENABLE_V21_ACTIVATION=on` + `MW_ENABLE_DYNAMIC_CADDY=off` → Caddy ask route stays at **permissive placeholder** (`allow: true`); no DB lookup, no reconciliation.
3. `MW_ENABLE_V21_ACTIVATION=on` + `MW_ENABLE_MWUI_EMBEDDED=off` → `/` returns 404 (or legacy HTML if fallback configured); no SPA, no embedded assets.
4. All three `on` → full v2.1 activation path.

**Invariant:** `serve` with **no flags set** (or all explicitly `off`) **must produce byte-identical HTTP responses to today's `legacy.Serve()`** for every path it currently serves.

---

## 2. Endpoint JSON Contracts

All `/api/*` endpoints except `GET /api/auth/status`, `POST /api/auth/setup`, `POST /api/auth/login` require **`AccessClass: web_session`** (session cookie + `X-CSRF-Token` header on mutations; same-origin check).

Error responses use a stable machine-readable `code` string:
```
HTTP <status>
Content-Type: application/json
{ "error": "<human message>", "code": "<ERROR_CODE>" }
```

### 2.1 GET /api/auth/status
**Access:** `public`
**Purpose:** Anonymous setup/health probe.

**Response 200:**
```json
{
  "setupRequired": true,
  "version": "v2.1.0",
  "buildDate": "2026-12-05T12:00:00Z"
}
```
**Fields:** `setupRequired` (bool), `version` (string, semver), `buildDate` (RFC3339).

---

### 2.2 POST /api/auth/setup
**Access:** `setup` (token required in JSON body `token`; optional `X-MW-Setup-Token` header for compatibility; never query string because URLs leak into logs/history)
**Purpose:** First-run super-user onboarding.

**Request:**
```json
{
  "token": "string (required, 64 hex chars)",
  "name": "string (1..100)",
  "email": "string (email format, required)",
  "ridSubject": "string (optional, OIDC subject to bind)",
  "password": "string (optional, min 12 chars; Argon2id break-glass only)"
}
```
**Validation:** `token` must match active setup token hash + not expired + unused; `email` unique; zero-user guard enforced in transaction.

**Response 201:**
```json
{
  "viewer": {
    "subject": "string",
    "tenantId": "string",
    "role": "owner",
    "authClass": "setup"
  },
  "sessionCookie": "mw_paas_session=<value>; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=43200"
}
```
**Error codes:** `SETUP_CLOSED` (403), `INVALID_TOKEN` (400), `TOKEN_EXPIRED` (400), `EMAIL_EXISTS` (409), `VALIDATION_FAILED` (400).

**Evidence action:** `setup.complete`

---

### 2.3 POST /api/auth/login
**Access:** `public` (credentials in body)
**Purpose:** Issue web session cookie after setup.

**Request:**
```json
{
  "email": "string (required)",
  "password": "string (required)",
  "ridToken": "string (optional; OIDC ID token for RID binding)"
}
```
**Response 200:**
```json
{
  "viewer": { "subject": "...", "tenantId": "...", "role": "...", "authClass": "web_session" },
  "csrfToken": "string (non-HttpOnly cookie value; see §3)"
}
```
**Set-Cookie:** `mw_paas_session=<signed>; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=43200`
**Error codes:** `INVALID_CREDENTIALS` (401), `SETUP_REQUIRED` (400), `RID_BINDING_FAILED` (400).

---

### 2.4 POST /api/auth/logout
**Access:** `web_session` (CSRF required)
**Purpose:** Revoke session.

**Request:** empty body
**Response 204:** no content
**Set-Cookie:** `mw_paas_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`
**Error code:** `UNAUTHORIZED` (401), `CSRF_INVALID` (403).

---

### 2.5 GET /api/status
**Access:** `web_session`
**Purpose:** Aggregated health + activation state for the 5 views.

**Response 200:**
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
  "setup": { "completed": true, "ownerEmail": "owner@example.com" }
}
```
**Error code:** `UNAUTHORIZED` (401).

---

### 2.6 GET /api/apps
**Access:** `web_session`
**Purpose:** List deployed apps for Deploy view.

**Response 200:**
```json
{
  "apps": [
    {
      "id": "string",
      "name": "string",
      "slug": "string",
      "status": "running|stopped|failed|deploying",
      "image": "string",
      "port": 8080,
      "minInstances": 0,
      "createdAt": "RFC3339",
      "updatedAt": "RFC3339",
      "customDomains": ["app.example.com"]
    }
  ]
}
```
**Error code:** `UNAUTHORIZED` (401).

---

### 2.7 POST /api/apps (deploy)
**Access:** `web_session` (CSRF required)
**Purpose:** Create or update an app deployment.

**Request:**
```json
{
  "name": "string (required, 1..63, DNS label)",
  "slug": "string (required, 1..63, DNS label, unique per tenant)",
  "image": "string (required, valid image ref)",
  "port": "integer (1..65535, default 8080)",
  "env": { "KEY": "value" },
  "minInstances": "integer (0..10, default 0)"
}
```
**Validation:** slug unique per tenant; image pullable; port not conflicting.

**Response 201:**
```json
{
  "app": { "id": "...", "name": "...", "slug": "...", "status": "deploying", ... },
  "deploymentId": "string",
  "correlationId": "string"
}
```
**Error codes:** `VALIDATION_FAILED` (400), `NAME_CONFLICT` (409), `IMAGE_PULL_FAILED` (422), `QUOTA_EXCEEDED` (429).

**Evidence action:** `app.deploy`

---

### 2.8 GET /api/domains
**Access:** `web_session`
**Purpose:** List custom domains for Domains view.

**Response 200:**
```json
{
  "domains": [
    {
      "id": "string",
      "appId": "string",
      "domain": "app.example.com",
      "status": "pending|verifying|verified|failed|expired",
      "verificationMethod": "dns|http|email",
      "verifiedAt": "RFC3339|null",
      "expiresAt": "RFC3339|null"
    }
  ]
}
```
**Error code:** `UNAUTHORIZED` (401).

---

### 2.9 GET /api/health
**Access:** `public`
**Purpose:** Liveness/readiness for orchestrators.

**Response 200:**
```json
{
  "status": "healthy|degraded|unhealthy",
  "checks": {
    "database": "ok|fail",
    "docker": "ok|fail",
    "caddyReconcile": "ok|stale|fail"
  },
  "timestamp": "RFC3339"
}
```
**Always returns 200** (liveness). Readiness signal in `status`.

---

### 2.10 POST /api/rollback
**Access:** `web_session` (CSRF required)
**Purpose:** Rollback an app to previous deployment.

**Request:**
```json
{
  "appId": "string (required)",
  "deploymentId": "string (optional; omit = previous)"
}
```
**Response 200:**
```json
{
  "app": { "id": "...", "status": "rolling_back", ... },
  "deploymentId": "string",
  "correlationId": "string"
}
```
**Error codes:** `NOT_FOUND` (404), `INVALID_STATE` (409), `NO_PREVIOUS_DEPLOYMENT` (400).

**Evidence action:** `app.rollback`

---

## 3. CSRF Contract

| Item | Specification |
|------|---------------|
| **Cookie name** | `mw_csrf_token` |
| **Cookie attributes** | `Path=/; Secure; SameSite=Lax` (NOT HttpOnly — SPA must read it) |
| **Header name** | `X-CSRF-Token` |
| **Issuance** | `POST /api/auth/login` and `POST /api/auth/setup` set the cookie with a fresh 32-byte hex value. |
| **Validation (Go)** | `middleware.go:validSessionMutation` — header present AND (Origin absent OR `sameOrigin(r, origin)` true). Constant-time compare not required (value is unguessable). |
| **SPA behavior** | On app load, read `document.cookie` for `mw_csrf_token`; include as `X-CSRF-Token` header on every mutating `fetch` (`POST`, `PUT`, `PATCH`, `DELETE`). |
| **Rotation** | New token issued on login/setup; old token invalidated on logout. |

---

## 4. SPA Serving Contract

| Flag | Behavior |
|------|----------|
| `MW_ENABLE_MWUI_EMBEDDED=on` + `MW_ENABLE_V21_ACTIVATION=on` | `GET /` → `index.html` (embedded via `go:embed` from `ui/dist`), `Cache-Control: no-store, must-revalidate`. |
| | `GET /assets/*` (hashed filenames) → `Cache-Control: public, max-age=31536000, immutable`. |
| | Unknown `GET <path>` (no API/route match) → **SPA fallback**: serve `index.html` (no-store). Only for `GET`/`HEAD`; other methods → 404. |
| | `ui/dist` missing at build time → **compile failure** (enforced by `//go:embed all:dist`). |
| `MW_ENABLE_MWUI_EMBEDDED=off` or `MW_ENABLE_V21_ACTIVATION=off` | `/` → 404 (or legacy HTML if `MW_LEGACY_UI_FALLBACK=1` is configured separately). No asset serving, no fallback. |

**Single origin:** All routes (`/`, `/api/*`, `/paas/*`, `/health*`) served on **:4440** by one `http.ServeMux`. No separate static file server.

---

## 5. Caddy Ask Route — Wiring & Reconciliation

**Current placeholder (active when `MW_ENABLE_V21_ACTIVATION=on` AND `MW_ENABLE_DYNAMIC_CADDY=off`):**
```go
// DefaultRoutes() line 122 (routes.go)
{Pattern: "GET /paas/caddy/ask/{token}", Access: auth.AccessCaddyAsk, Handler: publicJSON(http.StatusOK, map[string]bool{"allow": true})},
```

**Required replacement (exact wiring when `MW_ENABLE_DYNAMIC_CADDY=on`):**
```go
// In app.go New() or controlplane.Server init when flag on:
caddyDeps := controlplane.CaddyAskDependencies{
    Lookup:   entCaddyLookup{client: entClient},  // implements LookupCaddyDomain
    Client:   entClient,                          // fallback if Lookup nil
    Subnet:   cfg.ControlSubnet,                  // from config
    Now:      time.Now,
    Fallback: nil,                                // never allow by default
}
routes := controlplane.DefaultRoutes()
// Replace the placeholder route:
for i, rt := range routes {
    if rt.Pattern == "GET /paas/caddy/ask/{token}" {
        routes[i].Handler = controlplane.NewCaddyAskHandler(caddyDeps)
        break
    }
}
```

**Reconciliation behaviour (guarded by `MW_ENABLE_DYNAMIC_CADDY=on`):**
- **Source of truth:** Ent `CustomDomain` entities where `status == "verified"`.
- **Startup:** On server start, load all verified domains into in-memory allowlist (or query DB per-request — both acceptable; per-request is simpler and consistent with restart semantics).
- **Runtime changes:** When a `CustomDomain` transitions to `verified` → immediately allowed. When status changes to `failed`/`expired` (or entity deleted) → **immediately denied** on next request (no caching of allow decisions beyond request scope).
- **Restart:** No in-memory state persisted across restarts; allowlist rebuilt from DB. Non-verified domains are denied because they are no longer `verified`.
- **Fail-closed:** Any error (DB unavailable, lookup nil, subnet mismatch, token mismatch, domain not verified) → 403 with `{"error":"domain not allowed"}`.

---

## 6. Evidence Events — Activation Actions

Every activation action writes one `EvidenceEvent` row via Ent (schema in `ent/schema/evidenceevent.go`). Use the existing `AppendOnlyMixin` + `TenantMixin` + `TimeMixin`.

| Action | Trigger | `actor_subject` | `action` | `resource_type` | `resource_id` | `correlation_id` | `config_diff` | `payload` |
|--------|---------|-----------------|----------|-----------------|---------------|------------------|---------------|-----------|
| Setup complete | `POST /api/auth/setup` 201 | viewer.Subject | `setup.complete` | `user` | new user ID | request ID | `{}` | `{ "email": "...", "ridSubject": "..." }` |
| App deploy | `POST /api/apps` 201 | viewer.Subject | `app.deploy` | `app` | app ID | deployment ID | `{ "image": "...", "port": ..., "minInstances": ... }` | `{ "name": "...", "slug": "..." }` |
| Domain verify | CustomDomain status → `verified` (webhook or poll) | system | `domain.verify` | `custom_domain` | domain ID | domain ID | `{ "method": "dns", "status": "verified" }` | `{ "domain": "...", "appId": "..." }` |
| App rollback | `POST /api/rollback` 200 | viewer.Subject | `app.rollback` | `app` | app ID | rollback correlation ID | `{ "fromDeployment": "...", "toDeployment": "..." }` | `{ "appId": "..." }` |

**Required fields on every row:**
- `actor_subject` (string) — authenticated principal or `"system"`
- `action` (string, not empty) — one of the four above
- `resource_type` (string) — `"user" | "app" | "custom_domain"`
- `resource_id` (string) — entity ID
- `correlation_id` (string, not empty) — request/deployment/domain ID for traceability
- `config_diff` (JSON, optional) — before/after for mutations
- `payload` (JSON, optional) — context for debugging
- `signature` (string, optional) — HMAC over canonical JSON (future; empty for now)
- `occurred_at` (time, immutable) — `time.Now().UTC()`

**Write path:** Call `entClient.EvidenceEvent.Create().Set...().Save(ctx)` in the same transaction as the primary mutation (setup, deploy, rollback). Domain verify can be async but must use the same tenant context.

---

## 7. Legacy Seam — Files v2.1 Must NOT Touch

The following files/directories are **owned exclusively by `legacy.Serve()`** (root package `legacy`, invoked from `cmd/mw-cp/main.go:13` when `serve` subcommand runs without v2.1 flags). v2.1 code must not read, write, or depend on them.

| Path | Reason |
|------|--------|
| `legacy/` (entire package) | Complete production PaaS server; `Serve()` entry point. |
| `ui/index.html` | **Explicitly listed.** Currently overwritten by the UI spike (Vite build outputs here). Owner decision: will be restored to the original vanilla UI at the final gate. The React app in `ui/src/` must keep working whether this file is the old vanilla UI or the Vite `index.html`. |
| `ui/dist/` (when `MW_ENABLE_MWUI_EMBEDDED=off`) | Legacy may serve its own static assets from here; v2.1 embeds its own `ui/dist` via `go:embed` in `internal/ui/embed.go`. |
| `internal/controlplane/legacy_routes.go` (if exists) | Any route registration used only by legacy mux. |
| `cmd/mw-cp/main.go:13` (`legacy.Serve()`) | Entry point guard — v2.1 `App.Run()` is a separate code path. |
| `config/` (legacy config structs) | v2.1 uses `internal/config.Config`; legacy uses its own. |

**Boundary rule:** v2.1 imports `legacy` **never**. Legacy imports v2.1 **never**. They are two independent servers sharing only the Ent schema and database file.

---

## Appendix: Flag Matrix Quick Reference

| `MW_ENABLE_V21_ACTIVATION` | `MW_ENABLE_DYNAMIC_CADDY` | `MW_ENABLE_MWUI_EMBEDDED` | Result |
|----------------------------|---------------------------|---------------------------|--------|
| off | any | any | **Legacy only** — byte-identical to current `serve`. |
| on | off | off | v2.1 API routes active; Caddy ask = permissive placeholder; no SPA. |
| on | on | off | v2.1 API + real Caddy ask (DB-backed, reconciled); no SPA. |
| on | off | on | **Invalid** — UI requires V21 flag (enforced at startup). |
| on | on | on | **Full v2.1** — API, Caddy, SPA all active. |

---

**End of contract.** All four builders implement against this document. Do not invent fields, status codes, or behaviours not specified here.