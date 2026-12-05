package controlplane

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	"moonwitness-control-plane/ent"
	"moonwitness-control-plane/internal/auth"
)

// Server is the single HTTP server for both Control Plane APIs and the embedded SPA.
// It eliminates the legacy duplicated private UI mux (paas_ui.go:219-241) on the
// v2.1 activation path while preserving DefaultRoutes() for callers that do not
// need overrides.
type Server struct {
	httpServer *http.Server
	auth       auth.Authenticator
}

// ActivationFlags mirrors the three v2.1 feature flags for handler responses.
type ActivationFlags struct {
	V21Enabled          bool
	DynamicCaddyEnabled bool
	MWUIEmbeddedEnabled bool
}

// ActivationDeps carries every dependency the v2.1 activation handlers need.
// It is defined here so app-wiring implementations can use it directly and
// internal/app can construct it without depending on handler internals.
type ActivationDeps struct {
	Client          *ent.Client
	DB              *sql.DB
	Authenticator   auth.Authenticator
	Sessions        *auth.SessionManager
	Setup           auth.SetupService
	Flags           ActivationFlags
	Version         string
	BuildDate       string
	StartedAt       time.Time
	CaddyAdminURL   string
	CaddyReconciler *CaddyReconciler
}

// activationRoutesBuilder is supplied by the activation-handler implementation
// (see handlers_*.go owned by app-wiring-builder-2). It builds the ten /api/*
// routes from contract §2. A nil builder yields no activation routes, which
// keeps this package compiling before that implementation lands.
var activationRoutesBuilder func(ActivationDeps) []Route

// SetActivationRoutesBuilder registers the activation route builder. It is
// called once from the activation handler file's init().
func SetActivationRoutesBuilder(b func(ActivationDeps) []Route) {
	activationRoutesBuilder = b
}

// BuildActivationRoutes returns the registered activation routes for deps.
// Returns nil when no builder has been registered (e.g. legacy-only builds).
func BuildActivationRoutes(deps ActivationDeps) []Route {
	if activationRoutesBuilder == nil {
		return nil
	}
	return activationRoutesBuilder(deps)
}

// ServerOptions configures optional route replacements and fallbacks used by
// the v2.1 activation path. All fields are optional.
type ServerOptions struct {
	// CaddyAskHandler, when non-nil, replaces the permissive placeholder handler
	// on the "GET /paas/caddy/ask/{token}" route with the real DB-backed handler.
	CaddyAskHandler http.Handler

	// SPAHandler, when non-nil, is registered as the "/" catch-all fallback.
	// It must implement its own method checks and index.html fallback semantics.
	SPAHandler http.Handler

	// LegacyFallback, when non-nil and SPAHandler is nil, serves legacy HTML at "/".
	LegacyFallback http.Handler
}

// NewServer builds the single HTTP server from the unified route matrix.
func NewServer(addr string, authenticator auth.Authenticator, routes []Route) *Server {
	return NewServerWithOptions(addr, authenticator, routes, ServerOptions{})
}

// NewServerWithOptions builds the HTTP server, applying the requested route
// overrides before the mux is built. Overrides are applied in-place to the
// supplied route slice; callers should pass a freshly built DefaultRoutes().
func NewServerWithOptions(addr string, authenticator auth.Authenticator, routes []Route, opts ServerOptions) *Server {
	if opts.CaddyAskHandler != nil {
		for i := range routes {
			if routes[i].Pattern == "GET /paas/caddy/ask/{token}" {
				routes[i].Handler = opts.CaddyAskHandler
				break
			}
		}
	}

	if opts.SPAHandler != nil || opts.LegacyFallback != nil {
		spa := opts.SPAHandler
		if spa == nil {
			spa = opts.LegacyFallback
		}
		found := false
		for i := range routes {
			if routes[i].Pattern == "/" {
				routes[i].Handler = spa
				found = true
				break
			}
		}
		if !found {
			routes = append(routes, Route{Pattern: "/", Access: auth.AccessPublic, Handler: spa})
		}
	}

	mux := buildMux(authenticator, routes)
	return &Server{
		auth: authenticator,
		httpServer: &http.Server{
			Addr:              addr,
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
		},
	}
}

// ListenAndServe starts serving HTTP requests until closed.
func (s *Server) ListenAndServe() error {
	return s.httpServer.ListenAndServe()
}

// Shutdown gracefully drains active connections.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}
