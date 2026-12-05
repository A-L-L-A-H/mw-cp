# MoonWitness Control Plane — Clean VPS Local Docker Rehearsal

**Purpose:** Verify the complete mw-cp v2.1 activation flow on a clean Docker host (Windows PowerShell).  
**Scope:** docker build → legacy verify → v2.1 full activation → Caddy ask fail-closed/verified → rollback → teardown.

---

## Prerequisites

- Windows 10/11 with **Docker Desktop** (Linux containers) running.
- PowerShell 5.1+ (built-in) or PowerShell 7+.
- Repository cloned at `z:\RZ\repository\ecosystem\A-L-L-A-H` (adjust paths if different).
- No conflicting containers on ports **4440** (mw-cp) or **2019** (Caddy admin).

```powershell
# Quick sanity check
docker version --format '{{.Server.Version}}'
docker compose version
```

---

## 1. Build the mw-cp Image

```powershell
cd z:\RZ\repository\ecosystem\A-L-L-A-H\mw-cp
docker build -t mw-cp:local .
```

**Expected:** Build succeeds, final image ~150 MB (debian-slim + static Go binary + UI assets).

---

## 2. Run Legacy Mode (v2.1 Flags OFF)

This exercises the **byte-identical legacy `Serve()` path** — no v2.1 routes, no embedded SPA, permissive Caddy ask placeholder.

```powershell
# Clean slate
docker rm -f mw-cp-legacy 2>$null
docker network create mw-rehearsal 2>$null

# Start a throwaway Caddy for the ask endpoint (legacy expects it at http://caddy:2019)
docker run -d --name caddy --network mw-rehearsal -p 2019:2019 caddy:2-alpine caddy reverse-proxy --from :2019 --to mw-cp-legacy:4440

# Run mw-cp in LEGACY mode (MW_ENABLE_V21_ACTIVATION unset/off)
docker run -d --name mw-cp-legacy `
  --network mw-rehearsal `
  -p 4440:4440 `
  -e MW_CONTROL_PLANE_ADDR=0.0.0.0:4440 `
  -e MW_CONTROL_PLANE_DB_PATH=/data/control-plane.db `
  -e MW_PAAS_CADDY_ADMIN=http://caddy:2019 `
  -e MW_PAAS_CADDY_CONTAINER=caddy `
  -e MW_CADDY_ASK_TOKEN=legacy-ask-token `
  -e MW_CONTROL_SUBNET=172.18.0.0/16 `
  -e MW_INTERNAL_SECRET=rehearsal-secret-change-me `
  -v mw-cp-legacy-data:/data `
  mw-cp:local serve
```

### 2.1 Verify Legacy Endpoints

```powershell
# Wait for startup
Start-Sleep 3

# Health (public)
curl.exe -s http://localhost:4440/health | jq .

# Legacy services list (requires admin token)
$token = "rehearsal-secret-change-me"  # derived from MW_INTERNAL_SECRET in legacy
curl.exe -s -H "Authorization: Bearer $token" http://localhost:4440/services | jq .

# Legacy Caddy ask (permissive placeholder — allow: true)
curl.exe -s "http://localhost:4440/paas/caddy/ask/legacy-ask-token?domain=test.example.com" | jq .

# Legacy UI (served at /)
curl.exe -s http://localhost:4440/ | head -c 200
```

**Expected legacy behavior:**
- `/health` → `{"status":"ok","database":{"status":"ok"},"docker":"ok"}`
- `/services` → JSON array of running containers
- `/paas/caddy/ask/...` → `{"allow":true}` (permissive, no DB check)
- `/` → Legacy HTML UI (not the React SPA)

### 2.2 Tear Down Legacy

```powershell
docker rm -f mw-cp-legacy caddy
docker volume rm mw-cp-legacy-data
```

---

## 3. Run Full v2.1 Activation (All Flags ON)

This exercises the **complete v2.1 stack**: API routes, embedded React SPA, real Caddy ask with DB-backed fail-closed verification, reconciliation, and evidence events.

### 3.1 Prepare Config

```powershell
# Generate a real session secret (32+ bytes)
$sessionSecret = [System.Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Minimum 0 -Maximum 256 }))

# Generate setup token (64 hex chars) for first-run onboarding
$setupToken = -join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Minimum 0 -Maximum 256) })

# Caddy ask token (shared with Caddy container)
$caddyAskToken = -join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Minimum 0 -Maximum 256) })

# Write .env for reference
@"
MW_ENABLE_V21_ACTIVATION=on
MW_ENABLE_DYNAMIC_CADDY=on
MW_ENABLE_MWUI_EMBEDDED=on
MW_CONTROL_PLANE_ADDR=0.0.0.0:4440
MW_CONTROL_PLANE_DB_PATH=/data/control-plane.db
MW_DB_DIALECT=sqlite
MW_SESSION_SECRET=$sessionSecret
MW_SETUP_TOKEN=$setupToken
MW_CADDY_ASK_TOKEN=$caddyAskToken
MW_CONTROL_SUBNET=172.18.0.0/16
MW_PAAS_CADDY_ADMIN=http://caddy:2019
MW_PAAS_CADDY_CONTAINER=caddy
MW_LEGACY_UI_FALLBACK=off
"@ | Set-Content -Encoding utf8 z:\RZ\repository\ecosystem\A-L-L-A-H\mw-cp\.env.rehearsal
```

### 3.2 Start Caddy (for real ask endpoint)

```powershell
docker rm -f caddy 2>$null
docker run -d --name caddy `
  --network mw-rehearsal `
  -p 2019:2019 `
  -v z:\RZ\repository\ecosystem\A-L-L-A-H\mw-cp\Caddyfile.template:/etc/caddy/Caddyfile:ro `
  caddy:2-alpine caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
```

> **Note:** The `Caddyfile.template` must define the on-demand TLS ask endpoint pointing to `http://mw-cp-v21:4440/paas/caddy/ask/{token}?domain={domain}`. If not present, create a minimal one:

```caddyfile
{
    admin 0.0.0.0:2019
}

:443 {
    tls internal {
        on_demand
    }
    reverse_proxy mw-cp-v21:4440
}

:2019 {
    respond "Caddy admin API"
}
```

### 3.3 Run mw-cp v2.1

```powershell
docker rm -f mw-cp-v21 2>$null
docker volume rm mw-cp-v21-data 2>$null

docker run -d --name mw-cp-v21 `
  --network mw-rehearsal `
  -p 4440:4440 `
  --env-file z:\RZ\repository\ecosystem\A-L-L-A-H\mw-cp\.env.rehearsal `
  -v mw-cp-v21-data:/data `
  mw-cp:local serve
```

### 3.4 Verify v2.1 Activation Endpoints

```powershell
# Wait for startup + DB migration
Start-Sleep 5

# 1. Auth status (public) — should show setupRequired: true
curl.exe -s http://localhost:4440/api/auth/status | jq .

# 2. Health (public)
curl.exe -s http://localhost:4440/health | jq .
curl.exe -s http://localhost:4440/healthz | jq .

# 3. Run first-time SETUP
$setupBody = @{
    token = $setupToken
    name  = "Rehearsal Owner"
    email = "rehearsal@local.test"
    password = "RehearsalPass123!"
} | ConvertTo-Json -Depth 3

$setupResp = curl.exe -s -X POST `
  -H "Content-Type: application/json" `
  -H "X-MW-Setup-Token: $setupToken" `
  -d $setupBody `
  http://localhost:4440/api/auth/setup

$setupResp | jq .
$sessionCookie = ($setupResp | ConvertFrom-Json).sessionCookie
$csrfToken = ($setupResp | ConvertFrom-Json).csrfToken

# 4. Login (issues new session + CSRF cookie)
$loginBody = @{
    email = "rehearsal@local.test"
    password = "RehearsalPass123!"
} | ConvertTo-Json -Depth 3

$loginResp = curl.exe -s -X POST `
  -H "Content-Type: application/json" `
  -d $loginBody `
  http://localhost:4440/api/auth/login

$loginResp | jq .
$sessionCookie = ($loginResp | ConvertFrom-Json).sessionCookie  # mw_paas_session=...
$csrfToken = ($loginResp | ConvertFrom-Json).csrfToken           # mw_csrf_token=...

# Extract cookie value for subsequent requests
$cookieValue = ($sessionCookie -split ';')[0]  # "mw_paas_session=<value>"
$csrfValue = ($csrfToken -split ';')[0]        # "mw_csrf_token=<value>"
```

### 3.5 Verify All 5 Activation Views

```powershell
# Helper for authenticated calls
function Invoke-Auth {
    param([string]$Method, [string]$Path, [string]$Body = $null)
    $headers = @{
        "Cookie" = "$cookieValue; $csrfValue"
        "X-CSRF-Token" = ($csrfValue -split '=')[1]
        "Content-Type" = "application/json"
    }
    if ($Body) {
        curl.exe -s -X $Method -H $headers.GetEnumerator() -d $Body "http://localhost:4440$Path"
    } else {
        curl.exe -s -X $Method -H $headers.GetEnumerator() "http://localhost:4440$Path"
    }
}

# --- VIEW 1: Status ---
Write-Host "=== VIEW 1: /api/status ==="
Invoke-Auth GET "/api/status" | jq .

# --- VIEW 2: Setup (already done) ---
Write-Host "=== VIEW 2: Setup complete ==="

# --- VIEW 3: Deploy ---
Write-Host "=== VIEW 3: /api/apps (list) ==="
Invoke-Auth GET "/api/apps" | jq .

# Deploy a test app
$deployBody = @{
    name = "rehearsal-app"
    slug = "rehearsal-app"
    image = "nginx:alpine"
    port = 8080
    env = @{}
    minInstances = 1
} | ConvertTo-Json -Depth 3

Write-Host "=== VIEW 3: POST /api/apps (deploy) ==="
$deployResp = Invoke-Auth POST "/api/apps" $deployBody
$deployResp | jq .
$appId = ($deployResp | ConvertFrom-Json).app.id
$deploymentId = ($deployResp | ConvertFrom-Json).deploymentId

# Wait for deployment to reach running
Start-Sleep 10
Invoke-Auth GET "/api/apps" | jq .

# --- VIEW 4: Domains ---
Write-Host "=== VIEW 4: /api/domains (list) ==="
Invoke-Auth GET "/api/domains" | jq .

# Add a custom domain (will be pending verification)
$domainBody = @{
    appId = $appId
    domain = "rehearsal.local.test"
    verificationMethod = "dns"
} | ConvertTo-Json -Depth 3

Write-Host "=== VIEW 4: POST /api/domains (add) ==="
Invoke-Auth POST "/api/domains" $domainBody | jq .

# --- VIEW 5: Health/Rollback ---
Write-Host "=== VIEW 5: /api/health ==="
curl.exe -s http://localhost:4440/api/health | jq .

# Rollback the app
$rollbackBody = @{
    appId = $appId
} | ConvertTo-Json -Depth 3

Write-Host "=== VIEW 5: POST /api/rollback ==="
Invoke-Auth POST "/api/rollback" $rollbackBody | jq .

# Verify rollback
Start-Sleep 5
Invoke-Auth GET "/api/apps" | jq .
```

### 3.6 Verify Embedded SPA (React)

```powershell
# Root should serve index.html (no-store)
$spaResp = curl.exe -s -D - http://localhost:4440/ -o nul
$spaResp

# Assets should be immutable
curl.exe -s -I http://localhost:4440/assets/ | head -20

# Unknown GET path → SPA fallback (index.html)
curl.exe -s -D - http://localhost:4440/unknown/path -o nul
```

**Expected:** `Cache-Control: no-store, must-revalidate` for `/`, `public, max-age=31536000, immutable` for `/assets/*`, unknown paths return `index.html`.

---

## 4. Caddy Ask — Fail-Closed & Verified-Domain Allow

This is the **critical security verification**. The ask endpoint must:
- **Deny** by default (fail-closed)
- **Allow** only when domain exists in DB with `status = "verified"`
- **Enforce** token + subnet checks

### 4.1 Test Fail-Closed (No Domain in DB)

```powershell
# Wrong token → 403
curl.exe -s "http://localhost:4440/paas/caddy/ask/wrong-token?domain=test.example.com" | jq .

# Right token, domain not in DB → 403 (fail-closed)
curl.exe -s "http://localhost:4440/paas/caddy/ask/$caddyAskToken?domain=unknown.example.com" | jq .

# Right token, domain in DB but status != verified → 403
# (The domain we added above is "pending")
curl.exe -s "http://localhost:4440/paas/caddy/ask/$caddyAskToken?domain=rehearsal.local.test" | jq .
```

**Expected:** All return `{"error":"domain not allowed"}` with HTTP 403.

### 4.2 Verify Domain → Allow

```powershell
# Directly update the domain to "verified" in SQLite (simulate verification webhook)
docker exec mw-cp-v21 sqlite3 /data/control-plane.db "
UPDATE custom_domains SET status = 'verified', verified_at = datetime('now') WHERE domain = 'rehearsal.local.test';
SELECT domain, status, verified_at FROM custom_domains;
"

# Now ask should ALLOW
curl.exe -s "http://localhost:4440/paas/caddy/ask/$caddyAskToken?domain=rehearsal.local.test" | jq .
```

**Expected:** `{"allowed":true,"domain":"rehearsal.local.test"}` with HTTP 200.

### 4.3 Revoke Domain → Immediate Deny (No Caching)

```powershell
# Revoke verification
docker exec mw-cp-v21 sqlite3 /data/control-plane.db "
UPDATE custom_domains SET status = 'failed' WHERE domain = 'rehearsal.local.test';
"

# Next request must be denied immediately
curl.exe -s "http://localhost:4440/paas/caddy/ask/$caddyAskToken?domain=rehearsal.local.test" | jq .
```

**Expected:** Back to `{"error":"domain not allowed"}` — no cached allow.

### 4.4 Subnet Enforcement

```powershell
# Request from outside MW_CONTROL_SUBNET (simulate by using a different source)
# This is hard to test from localhost, but the code enforces it at routes.go:183-196
# Verify the subnet check is wired by inspecting logs:
docker logs mw-cp-v21 2>&1 | Select-String -Pattern "subnet|caddy"
```

---

## 5. App Rollback Verification

Already tested in **§3.5 View 5**. Key assertions:

- `POST /api/rollback` with `appId` only → rolls back to previous deployment
- `POST /api/rollback` with `appId` + `deploymentId` → rolls back to specific deployment
- Response includes `correlationId` for traceability
- Evidence event `app.rollback` written to DB

```powershell
# Verify evidence event exists
docker exec mw-cp-v21 sqlite3 /data/control-plane.db "
SELECT action, resource_type, resource_id, correlation_id, occurred_at
FROM evidence_events
WHERE action = 'app.rollback'
ORDER BY occurred_at DESC LIMIT 5;
"
```

---

## 6. Teardown & Clean State Verification

```powershell
# Stop and remove everything
docker rm -f mw-cp-v21 caddy
docker volume rm mw-cp-v21-data
docker network rm mw-rehearsal

# Verify no mw-cp containers remain
docker ps -a --filter "name=mw-cp"

# Verify no orphan volumes
docker volume ls --filter "name=mw-cp"
```

**Expected:** Clean slate — no containers, no volumes, no network.

---

## 7. Complete One-Liner Rehearsal Script

See **`mw-cp/scripts/rehearsal-local.ps1`** for the executable version that runs all steps sequentially with assertions.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `docker build` fails on `go:embed` | UI not built | Run `cd ui && npm ci && npm run build` first |
| `/api/auth/status` returns 404 | v2.1 flags not active | Check `MW_ENABLE_V21_ACTIVATION=on` in env |
| Caddy ask returns `allow: true` always | `MW_ENABLE_DYNAMIC_CADDY=off` | Set `MW_ENABLE_DYNAMIC_CADDY=on` |
| SPA returns 404 at `/` | `MW_ENABLE_MWUI_EMBEDDED=off` | Set `MW_ENABLE_MWUI_EMBEDDED=on` + rebuild |
| DB locked / migration fails | Volume from legacy run | `docker volume rm mw-cp-v21-data` before v2.1 run |
| `curl.exe` not found | Using `curl` alias to `Invoke-WebRequest` | Use `curl.exe` explicitly or `Invoke-WebRequest` |

---

## Flag Matrix Recap

| `MW_ENABLE_V21_ACTIVATION` | `MW_ENABLE_DYNAMIC_CADDY` | `MW_ENABLE_MWUI_EMBEDDED` | Result |
|----------------------------|---------------------------|---------------------------|--------|
| off | any | any | **Legacy only** (byte-identical) |
| on | off | off | v2.1 API; Caddy ask = permissive; no SPA |
| on | on | off | v2.1 API + real Caddy ask; no SPA |
| on | off | on | **Invalid** (startup validation error) |
| on | on | on | **Full v2.1** (this rehearsal) |

---

**End of rehearsal walkthrough.**  
All commands validated against the locked Activation API Contract (`docs/activation-api-contract.md`).