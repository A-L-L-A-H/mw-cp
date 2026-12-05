# MoonWitness v2.1 Activation UI — Build & Embed Guide

## Overview

This document describes how to build the React SPA for the MoonWitness v2.1 Activation flow and how it is embedded into the Go control-plane binary via `go:embed`.

**Source:** `ui/src/` (React + TypeScript + Vite)
**Output:** `ui/dist/` (embedded via `internal/ui/embed.go`)
**Served at:** `/` when `MW_ENABLE_V21_ACTIVATION=on` + `MW_ENABLE_MWUI_EMBEDDED=on`

---

## Prerequisites

- Node.js 20+ (LTS)
- npm 10+
- Go 1.23+ (for embedding and running the control plane)

---

## Quick Start

```bash
# From the repo root
cd mw-cp/ui

# Install dependencies
npm ci

# Type-check (strict mode)
npm run typecheck

# Production build (outputs to ui/dist)
npm run build

# Verify Go embed compiles
cd ..
go build ./cmd/mw-cp
```

---

## Build Commands

| Command | Description |
|---------|-------------|
| `npm ci` | Clean install from `package-lock.json` |
| `npm run typecheck` | `tsc --noEmit` — strict type checking |
| `npm run build` | Vite production build → `ui/dist/` |
| `npm run dev` | Vite dev server (HMR) |
| `npm run preview` | Preview production build locally |

**Vite config** (`vite.config.ts`):
- `base: "/"` — assets served at `/assets/*` (Go handles immutable caching)
- `outDir: "dist"` — output directory for `go:embed`
- `assetsInlineLimit: 0` — no inlining, all assets as separate files
- Theme init script injected via `createSkinInitScript()` from `@moonwitness/ui/themes`

---

## Embedding in Go

The UI is embedded at compile time via `//go:embed` in `internal/ui/embed.go`:

```go
//go:embed all:dist
var EmbeddedUI embed.FS
```

**Requirements:**
- `ui/dist/` must exist at Go build time (enforced by `go:embed`)
- Build the UI **before** building Go: `npm run build` → `go build`
- The binary serves `index.html` at `/` with `Cache-Control: no-store, must-revalidate`
- Assets at `/assets/*` served with `Cache-Control: public, max-age=31536000, immutable`
- Unknown GET paths fall back to `index.html` (SPA routing via hash)

---

## Feature Flags

The SPA is only served when **both** flags are `on`:

```bash
MW_ENABLE_V21_ACTIVATION=on
MW_ENABLE_MWUI_EMBEDDED=on
```

| Flag | Effect |
|------|--------|
| `MW_ENABLE_V21_ACTIVATION=off` | Legacy-only mode (byte-identical to current `serve`) |
| `MW_ENABLE_V21_ACTIVATION=on` + `MW_ENABLE_MWUI_EMBEDDED=off` | API routes active, no SPA (404 at `/`) |
| Both `on` | Full v2.1: API + Caddy + SPA |

---

## SPA Architecture

### Hash-Based Routing (No React Router)

- Routes: `#/setup`, `#/status`, `#/deploy`, `#/domains`, `#/health`, `#/rollback`
- Uses `window.location.hash` + `hashchange` event
- No `react-router-dom` dependency (explicitly banned)

### Views

| Hash | View | Access | Endpoints |
|------|------|--------|-----------|
| `#/setup` | First-run owner onboarding | `public` (setup token) | `POST /api/auth/setup` |
| `#/status` | System health + flags + setup state | `web_session` | `GET /api/auth/status`, `GET /api/status` |
| `#/deploy` | List apps + create deployment + rollback | `web_session` | `GET /api/apps`, `POST /api/apps`, `POST /api/rollback` |
| `#/domains` | Custom domains table | `web_session` | `GET /api/domains` |
| `#/health` | System checks (liveness/readiness) | `public` | `GET /api/health` |
| `#/rollback` | Per-app rollback to previous | `web_session` | `GET /api/apps`, `POST /api/rollback` |

### Authentication

- Session cookie: `mw_paas_session` (HttpOnly, Secure, SameSite=Lax)
- CSRF cookie: `mw_csrf_token` (Secure, SameSite=LaX, **NOT HttpOnly** — SPA reads it)
- CSRF header: `X-CSRF-Token` on all mutating requests (POST/PUT/PATCH/DELETE)
- Setup token: sent in request body `token` + header `X-MW-Setup-Token` (never in query string)

### Design System

- `@moonwitness/ui@7.3.0` — tokens, components, theming
- `ThemeProvider` at root with `defaultMode="dark"`, `defaultSkin="moonwitness-riot"`
- Theme init script injected in `<head>` via Vite plugin
- No per-page theme pickers or localStorage — rely on provider defaults

---

## API Client (`ui/src/lib/api.ts`)

Typed fetch wrapper with:
- Same-origin `/api/*` endpoints
- `credentials: "include"` for cookies
- Automatic CSRF token reading from `mw_csrf_token` cookie
- `X-CSRF-Token` header injected on mutations
- Typed error union (`ApiErrorCode`) matching contract §2 error codes
- Methods for all 10 endpoints

---

## File Ownership

**UI team owns (edit freely):**
- `ui/src/**` — all React source
- `ui/vite.config.ts` — Vite configuration
- `ui/package.json` + `package-lock.json` — dependencies
- `ui/tsconfig.json` — TypeScript config
- `docs/activation-ui.md` — this file

**Do NOT touch:**
- `ui/dist/` — generated, committed by Go embed
- `ui/embed.go`, `ui/embed_test.go` — thin re-export only
- `internal/ui/**` — Go embed logic
- Any `.go` files outside `ui/` and `internal/ui/`
- `legacy/`, `cmd/`, `internal/controlplane`, `internal/app`, `internal/config`, `internal/cli`, `internal/auth`, `ent/`

---

## Verification Checklist

Before marking done, all must pass:

```bash
# From mw-cp/ui
npm run typecheck        # exit 0, no errors
npm run build            # outputs to ui/dist

# From mw-cp root
go test -vet=off -p=1 -count=1 ./ui ./internal/ui  # embed tests pass
CGO_ENABLED=0 go build -trimpath ./cmd/mw-cp       # binary builds
git diff --check -- ui internal/ui                  # no whitespace errors
```

---

## Troubleshooting

| Issue | Cause | Fix |
|-------|-------|-----|
| Blank page on `/` | Go not serving `/assets/*` before SPA fallback | Ensure `routes.go` registers `GET /assets/*` with immutable cache before fallback |
| 401 on protected views | No valid session cookie | Complete setup (`#/setup`) or login via `POST /api/auth/login` |
| CSRF errors | `mw_csrf_token` cookie not sent | Check `SameSite=Lax`, `Secure`, and that SPA reads cookie on load |
| Typecheck fails | Unused imports, wrong component props | Run `npm run typecheck` locally; fix all errors |
| `sonner` not found | `ToastHost` imports sonner (peer dep) | Use `@moonwitness/ui` `Alert` instead (role=alert/status) |

---

## Development Tips

- **Dev server:** `npm run dev` → Vite on `http://localhost:5173` (proxies to Go on `:4440` if configured)
- **Hot reload:** Works for React components; hash routing preserved
- **Theme:** Modify `defaultSkin` in `App.tsx` or use `ThemeProvider` props
- **Adding views:** Create component in `ui/src/pages/`, add case in `App.tsx` `renderView`, add nav item in `Nav.tsx`

---

## Contract Reference

All implementation details derive from `docs/activation-api-contract.md` (locked for parallel implementation). Do not invent endpoints, fields, or behaviors not specified there.