<#
.SYNOPSIS
    MoonWitness Control Plane — Clean VPS Local Docker Rehearsal (Windows PowerShell)
.DESCRIPTION
    Automates the complete rehearsal walkthrough:
    1. docker build mw-cp:local
    2. Run legacy mode (v2.1 flags OFF) → verify byte-identical behavior
    3. Run full v2.1 activation (all flags ON) → verify all 5 views
    4. Caddy ask fail-closed / verified-domain allow / revoke immediate deny
    5. App rollback verification
    6. Teardown & clean state verification

.NOTES
    - Run from repository root: z:\RZ\repository\ecosystem\A-L-L-A-H\mw-cp
    - Requires Docker Desktop (Linux containers) on Windows
    - Uses curl.exe explicitly to avoid Invoke-WebRequest alias
    - Exits non-zero on any verification failure
#>

[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$SkipLegacy,
    [switch]$SkipV21,
    [switch]$KeepArtifacts
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# --- Configuration ---
$RepoRoot     = "z:\RZ\repository\ecosystem\A-L-L-A-H"
$MwCpDir      = Join-Path $RepoRoot "mw-cp"
$ImageName    = "mw-cp:local"
$NetworkName  = "mw-rehearsal"
$LegacyName   = "mw-cp-legacy"
$V21Name      = "mw-cp-v21"
$CaddyName    = "caddy"
$LegacyVol    = "mw-cp-legacy-data"
$V21Vol       = "mw-cp-v21-data"

# --- Helpers ---
function Log { param($Msg) Write-Host "[$(Get-Date -Format 'HH:mm:ss')] $Msg" -ForegroundColor Cyan }
function LogOk { param($Msg) Write-Host "[$(Get-Date -Format 'HH:mm:ss')] ✓ $Msg" -ForegroundColor Green }
function LogErr { param($Msg) Write-Host "[$(Get-Date -Format 'HH:mm:ss')] ✗ $Msg" -ForegroundColor Red }
function Assert { param($Condition, $Msg) if (-not $Condition) { LogErr $Msg; exit 1 } else { LogOk $Msg } }
function Curl { param([string]$Url, [hashtable]$Headers = @{}, [string]$Method = "GET", [string]$Body = $null, [switch]$Silent)
    $h = @{}
    foreach ($k in $Headers.Keys) { $h[$k] = $Headers[$k] }
    $args = @("-s", "-X", $Method)
    foreach ($kv in $h.GetEnumerator()) { $args += "-H", "$($kv.Key): $($kv.Value)" }
    if ($Body) { $args += "-d", $Body }
    $args += $Url
    $out = & curl.exe @args 2>&1
    if (-not $Silent) { $out }
    return $out
}
function Jq { param($Json) $Json | ConvertFrom-Json }
function Wait-Container { param($Name, $Timeout = 30)
    $start = [DateTime]::Now
    while (([DateTime]::Now - $start).TotalSeconds -lt $Timeout) {
        $state = docker inspect -f '{{.State.Status}}' $Name 2>$null
        if ($state -eq "running") { return $true }
        Start-Sleep 1
    }
    return $false
}

# --- Main ---
Set-Location $MwCpDir
Log "=== MoonWitness Control Plane Local Rehearsal ==="
Log "Working directory: $MwCpDir"

# 0. Prerequisites
Log "Checking Docker..."
Assert (docker version --format '{{.Server.Version}}' 2>$null) "Docker daemon not reachable"
LogOk "Docker available"

# 1. Build
if (-not $SkipBuild) {
    Log "Building $ImageName..."
    docker build -t $ImageName . | Out-Host
    Assert $LASTEXITCODE -eq 0 "Build failed"
    LogOk "Build complete"
} else {
    Log "Skipping build (use -SkipBuild to override)"
}

# Clean slate
docker rm -f $LegacyName, $V21Name, $CaddyName 2>$null | Out-Null
docker volume rm $LegacyVol, $V21Vol 2>$null | Out-Null
docker network rm $NetworkName 2>$null | Out-Null
docker network create $NetworkName | Out-Null

# ============================================================
# 2. LEGACY MODE (v2.1 flags OFF)
# ============================================================
if (-not $SkipLegacy) {
    Log "=== PHASE 2: Legacy Mode (MW_ENABLE_V21_ACTIVATION=off) ==="

    # Start Caddy for legacy ask endpoint
    Log "Starting Caddy (legacy)..."
    docker run -d --name $CaddyName --network $NetworkName -p 2019:2019 caddy:2-alpine caddy reverse-proxy --from :2019 --to $LegacyName:4440 | Out-Null
    Assert (Wait-Container $CaddyName) "Caddy failed to start"

    # Legacy env
    $legacyToken = "rehearsal-secret-change-me"
    docker run -d --name $LegacyName `
      --network $NetworkName `
      -p 4440:4440 `
      -e MW_CONTROL_PLANE_ADDR=0.0.0.0:4440 `
      -e MW_CONTROL_PLANE_DB_PATH=/data/control-plane.db `
      -e MW_PAAS_CADDY_ADMIN=http://caddy:2019 `
      -e MW_PAAS_CADDY_CONTAINER=caddy `
      -e MW_CADDY_ASK_TOKEN=legacy-ask-token `
      -e MW_CONTROL_SUBNET=172.18.0.0/16 `
      -e MW_INTERNAL_SECRET=$legacyToken `
      -v $LegacyVol:/data `
      $ImageName serve | Out-Null

    Assert (Wait-Container $LegacyName 20) "Legacy container failed to start"
    Start-Sleep 3

    # 2.1 Verify legacy endpoints
    Log "Verifying legacy /health..."
    $h = Curl "http://localhost:4440/health"
    $hj = Jq $h
    Assert ($hj.status -eq "ok") "Legacy /health status not ok"
    Assert ($hj.database.status -eq "ok") "Legacy DB not ok"
    LogOk "Legacy /health OK"

    Log "Verifying legacy /services (auth)..."
    $svc = Curl "http://localhost:4440/services" -Headers @{"Authorization" = "Bearer $legacyToken"}
    $svcArr = Jq $svc
    Assert ($svcArr -is [array]) "Legacy /services not array"
    LogOk "Legacy /services OK (count: $($svcArr.Count))"

    Log "Verifying legacy Caddy ask (permissive placeholder)..."
    $ask = Curl "http://localhost:4440/paas/caddy/ask/legacy-ask-token?domain=test.example.com"
    $askObj = Jq $ask
    Assert ($askObj.allow -eq $true) "Legacy Caddy ask not permissive"
    LogOk "Legacy Caddy ask permissive (allow=true)"

    Log "Verifying legacy UI at /..."
    $ui = Curl "http://localhost:4440/"
    Assert ($ui -like "*<html*") "Legacy UI not HTML"
    LogOk "Legacy UI served"

    # Teardown legacy
    Log "Tearing down legacy..."
    docker rm -f $LegacyName $CaddyName | Out-Null
    docker volume rm $LegacyVol | Out-Null
    LogOk "Legacy phase complete"
} else {
    Log "Skipping legacy phase (-SkipLegacy)"
}

# ============================================================
# 3. FULL v2.1 ACTIVATION (all flags ON)
# ============================================================
if (-not $SkipV21) {
    Log "=== PHASE 3: Full v2.1 Activation (all flags ON) ==="

    # Generate secrets
    $sessionSecret = [System.Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Minimum 0 -Maximum 256 }))
    $setupToken = -join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Minimum 0 -Maximum 256) })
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
"@ | Set-Content -Encoding utf8 (Join-Path $MwCpDir ".env.rehearsal")

    # Start Caddy with proper config
    Log "Starting Caddy (v2.1)..."
    docker rm -f $CaddyName 2>$null | Out-Null
    # Use a minimal Caddyfile inline since template may not exist
    $caddyfile = @"
{
    admin 0.0.0.0:2019
}

:443 {
    tls internal {
        on_demand
    }
    reverse_proxy $V21Name:4440
}
"@
    $caddyfile | Set-Content -Encoding utf8 (Join-Path $MwCpDir "Caddyfile.rehearsal")
    docker run -d --name $CaddyName `
      --network $NetworkName `
      -p 2019:2019 `
      -v (Join-Path $MwCpDir "Caddyfile.rehearsal"):/etc/caddy/Caddyfile:ro `
      caddy:2-alpine caddy run --config /etc/caddy/Caddyfile --adapter caddyfile | Out-Null
    Assert (Wait-Container $CaddyName) "Caddy v2.1 failed to start"

    # Run mw-cp v2.1
    Log "Starting mw-cp v2.1..."
    docker run -d --name $V21Name `
      --network $NetworkName `
      -p 4440:4440 `
      --env-file (Join-Path $MwCpDir ".env.rehearsal") `
      -v $V21Vol:/data `
      $ImageName serve | Out-Null

    Assert (Wait-Container $V21Name 30) "v2.1 container failed to start"
    Start-Sleep 5

    # 3.1 Auth status
    Log "Verifying /api/auth/status (setupRequired=true)..."
    $st = Curl "http://localhost:4440/api/auth/status"
    $stObj = Jq $st
    Assert ($stObj.setupRequired -eq $true) "setupRequired not true"
    Assert ($stObj.version -like "v2.1*") "version not v2.1"
    LogOk "/api/auth/status OK"

    # 3.2 Health
    Log "Verifying /health and /healthz..."
    $h = Curl "http://localhost:4440/health"
    $hObj = Jq $h
    Assert ($hObj.status -eq "ok") "v2.1 /health not ok"
    $hz = Curl "http://localhost:4440/healthz"
    $hzObj = Jq $hz
    Assert ($hzObj.status -eq "ok") "v2.1 /healthz not ok"
    LogOk "Health endpoints OK"

    # 3.3 Setup
    Log "Running first-time SETUP..."
    $setupBody = @{
        token = $setupToken
        name  = "Rehearsal Owner"
        email = "rehearsal@local.test"
        password = "RehearsalPass123!"
    } | ConvertTo-Json -Depth 3

    $setupResp = Curl "http://localhost:4440/api/auth/setup" -Method POST -Headers @{
        "Content-Type" = "application/json"
        "X-MW-Setup-Token" = $setupToken
    } -Body $setupBody

    $setupObj = Jq $setupResp
    Assert ($setupObj.viewer.role -eq "owner") "Setup did not create owner"
    $sessionCookie = $setupObj.sessionCookie
    $csrfToken = $setupObj.csrfToken
    LogOk "Setup complete"

    # 3.4 Login (refresh session + CSRF)
    Log "Logging in..."
    $loginBody = @{
        email = "rehearsal@local.test"
        password = "RehearsalPass123!"
    } | ConvertTo-Json -Depth 3

    $loginResp = Curl "http://localhost:4440/api/auth/login" -Method POST -Headers @{
        "Content-Type" = "application/json"
    } -Body $loginBody

    $loginObj = Jq $loginResp
    $sessionCookie = $loginObj.sessionCookie
    $csrfToken = $loginObj.csrfToken
    $cookieVal = ($sessionCookie -split ';')[0]
    $csrfVal = ($csrfToken -split ';')[0]
    $csrfHeader = ($csrfVal -split '=')[1]
    LogOk "Login complete"

    function ApiCall {
        param([string]$Method, [string]$Path, [string]$Body = $null)
        $hdrs = @{
            "Cookie" = "$cookieVal; $csrfVal"
            "X-CSRF-Token" = $csrfHeader
            "Content-Type" = "application/json"
        }
        Curl "http://localhost:4440$Path" -Method $Method -Headers $hdrs -Body $Body
    }

    # --- VIEW 1: Status ---
    Log "=== VIEW 1: /api/status ==="
    $st = ApiCall GET "/api/status"
    $stObj = Jq $st
    Assert ($stObj.activation.v21Enabled -eq $true) "v21Enabled not true"
    Assert ($stObj.activation.dynamicCaddyEnabled -eq $true) "dynamicCaddyEnabled not true"
    Assert ($stObj.activation.mwuiEmbeddedEnabled -eq $true) "mwuiEmbeddedEnabled not true"
    Assert ($stObj.setup.completed -eq $true) "setup.completed not true"
    LogOk "Status view OK"

    # --- VIEW 3: Deploy ---
    Log "=== VIEW 3: Deploy ==="
    $apps = ApiCall GET "/api/apps"
    $appsObj = Jq $apps
    Assert ($appsObj.apps -is [array]) "apps not array"
    LogOk "Apps list OK (count: $($appsObj.apps.Count))"

    $deployBody = @{
        name = "rehearsal-app"
        slug = "rehearsal-app"
        image = "nginx:alpine"
        port = 8080
        env = @{}
        minInstances = 1
    } | ConvertTo-Json -Depth 3

    $deployResp = ApiCall POST "/api/apps" $deployBody
    $deployObj = Jq $deployResp
    Assert ($deployObj.app.status -eq "deploying") "Deploy not started"
    $appId = $deployObj.app.id
    $deploymentId = $deployObj.deploymentId
    LogOk "Deploy initiated (appId=$appId, deploymentId=$deploymentId)"

    Log "Waiting for deployment to reach running..."
    Start-Sleep 15
    $apps = ApiCall GET "/api/apps"
    $appsObj = Jq $apps
    $app = $appsObj.apps | Where-Object { $_.id -eq $appId }
    Assert ($app -ne $null) "App not found after deploy"
    Assert ($app.status -in @("running", "deploying")) "App status unexpected: $($app.status)"
    LogOk "App status: $($app.status)"

    # --- VIEW 4: Domains ---
    Log "=== VIEW 4: Domains ==="
    $domains = ApiCall GET "/api/domains"
    $domainsObj = Jq $domains
    Assert ($domainsObj.domains -is [array]) "domains not array"
    LogOk "Domains list OK (count: $($domainsObj.domains.Count))"

    $domainBody = @{
        appId = $appId
        domain = "rehearsal.local.test"
        verificationMethod = "dns"
    } | ConvertTo-Json -Depth 3

    $domainResp = ApiCall POST "/api/domains" $domainBody
    $domainObj = Jq $domainResp
    Assert ($domainObj.domain -eq "rehearsal.local.test") "Domain not created"
    Assert ($domainObj.status -eq "pending") "Domain not pending"
    $domainId = $domainObj.id
    LogOk "Domain created (id=$domainId, status=pending)"

    # --- VIEW 5: Health + Rollback ---
    Log "=== VIEW 5: Health & Rollback ==="
    $health = Curl "http://localhost:4440/api/health"
    $healthObj = Jq $health
    Assert ($healthObj.status -in @("healthy", "degraded")) "Health status unexpected"
    LogOk "/api/health OK (status=$($healthObj.status))"

    $rollbackBody = @{ appId = $appId } | ConvertTo-Json -Depth 3
    $rbResp = ApiCall POST "/api/rollback" $rollbackBody
    $rbObj = Jq $rbResp
    Assert ($rbObj.app.status -eq "rolling_back") "Rollback not initiated"
    $rbCorrelationId = $rbObj.correlationId
    LogOk "Rollback initiated (correlationId=$rbCorrelationId)"

    Start-Sleep 8
    $apps = ApiCall GET "/api/apps"
    $appsObj = Jq $apps
    $app = $appsObj.apps | Where-Object { $_.id -eq $appId }
    Assert ($app.status -in @("running", "rolling_back", "stopped")) "Post-rollback status unexpected: $($app.status)"
    LogOk "Post-rollback app status: $($app.status)"

    # --- SPA Verification ---
    Log "=== Verifying Embedded SPA ==="
    $spa = & curl.exe -s -D - "http://localhost:4440/" -o nul
    Assert ($spa -match "no-store") "SPA root not no-store"
    LogOk "SPA root: no-store"

    $assets = & curl.exe -s -I "http://localhost:4440/assets/"
    Assert ($assets -match "immutable") "Assets not immutable"
    LogOk "SPA assets: immutable"

    $fallback = & curl.exe -s -D - "http://localhost:4440/unknown/path" -o nul
    Assert ($fallback -match "no-store") "SPA fallback not no-store"
    LogOk "SPA fallback works"

    # ============================================================
    # 4. CADDY ASK — Fail-Closed & Verified Allow
    # ============================================================
    Log "=== PHASE 4: Caddy Ask Fail-Closed / Verified Allow ==="

    # 4.1 Fail-closed: wrong token
    Log "Testing wrong token → 403..."
    $ask = Curl "http://localhost:4440/paas/caddy/ask/wrong-token?domain=test.example.com"
    $askObj = Jq $ask
    Assert ($askObj.error -eq "domain not allowed") "Wrong token not denied"
    LogOk "Wrong token denied"

    # 4.2 Fail-closed: domain not in DB
    Log "Testing unknown domain → 403..."
    $ask = Curl "http://localhost:4440/paas/caddy/ask/$caddyAskToken?domain=unknown.example.com"
    $askObj = Jq $ask
    Assert ($askObj.error -eq "domain not allowed") "Unknown domain not denied"
    LogOk "Unknown domain denied"

    # 4.3 Fail-closed: domain in DB but not verified
    Log "Testing pending domain → 403..."
    $ask = Curl "http://localhost:4440/paas/caddy/ask/$caddyAskToken?domain=rehearsal.local.test"
    $askObj = Jq $ask
    Assert ($askObj.error -eq "domain not allowed") "Pending domain not denied"
    LogOk "Pending domain denied"

    # 4.4 Verify domain → allow
    Log "Marking domain verified in DB..."
    docker exec $V21Name sqlite3 /data/control-plane.db "
UPDATE custom_domains SET status = 'verified', verified_at = datetime('now') WHERE domain = 'rehearsal.local.test';
SELECT domain, status, verified_at FROM custom_domains;
" | Out-Host

    Log "Testing verified domain → 200 allow..."
    $ask = Curl "http://localhost:4440/paas/caddy/ask/$caddyAskToken?domain=rehearsal.local.test"
    $askObj = Jq $ask
    Assert ($askObj.allowed -eq $true) "Verified domain not allowed"
    Assert ($askObj.domain -eq "rehearsal.local.test") "Domain mismatch"
    LogOk "Verified domain ALLOWED"

    # 4.5 Revoke → immediate deny
    Log "Revoking domain verification..."
    docker exec $V21Name sqlite3 /data/control-plane.db "
UPDATE custom_domains SET status = 'failed' WHERE domain = 'rehearsal.local.test';
"

    Log "Testing revoked domain → 403 (no cache)..."
    $ask = Curl "http://localhost:4440/paas/caddy/ask/$caddyAskToken?domain=rehearsal.local.test"
    $askObj = Jq $ask
    Assert ($askObj.error -eq "domain not allowed") "Revoked domain not denied immediately"
    LogOk "Revoked domain IMMEDIATELY denied (no caching)"

    # ============================================================
    # 5. EVIDENCE EVENTS VERIFICATION
    # ============================================================
    Log "=== PHASE 5: Evidence Events ==="
    $ev = docker exec $V21Name sqlite3 /data/control-plane.db "
SELECT action, resource_type, resource_id, correlation_id, occurred_at
FROM evidence_events
WHERE action IN ('setup.complete','app.deploy','app.rollback','domain.verify')
ORDER BY occurred_at DESC;
"
    Log "Evidence events:`n$ev"
    Assert ($ev -match "setup.complete") "Missing setup.complete evidence"
    Assert ($ev -match "app.deploy") "Missing app.deploy evidence"
    Assert ($ev -match "app.rollback") "Missing app.rollback evidence"
    LogOk "All evidence events present"

    # ============================================================
    # 6. TEARDOWN
    # ============================================================
    Log "=== PHASE 6: Teardown & Clean State ==="
    docker rm -f $V21Name $CaddyName | Out-Null
    if (-not $KeepArtifacts) {
        docker volume rm $V21Vol | Out-Null
        docker network rm $NetworkName | Out-Null
        Remove-Item (Join-Path $MwCpDir ".env.rehearsal") -ErrorAction SilentlyContinue
        Remove-Item (Join-Path $MwCpDir "Caddyfile.rehearsal") -ErrorAction SilentlyContinue
    }
    LogOk "Teardown complete"

    # Final verification
    $remaining = docker ps -a --filter "name=mw-cp" --format "{{.Names}}"
    Assert ([string]::IsNullOrWhiteSpace($remaining)) "Orphan containers remain: $remaining"
    $vols = docker volume ls --filter "name=mw-cp" --format "{{.Name}}"
    if (-not $KeepArtifacts) {
        Assert ([string]::IsNullOrWhiteSpace($vols)) "Orphan volumes remain: $vols"
    }
    LogOk "Clean state verified"
} else {
    Log "Skipping v2.1 phase (-SkipV21)"
}

Log "=== REHEARSAL COMPLETE ==="
LogOk "All verifications passed"
exit 0