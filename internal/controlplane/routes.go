package controlplane

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"entgo.io/ent/dialect"

	"moonwitness-control-plane/ent"
	"moonwitness-control-plane/ent/customdomain"
	"moonwitness-control-plane/internal/auth"
	"moonwitness-control-plane/internal/config"
)

// Route is one entry in the canonical control plane route matrix.
type Route struct {
	Pattern string
	Access  auth.AccessClass
	Handler http.Handler
}

// CaddyDomainLookup is the Ent/DB seam used by the Caddy on-demand TLS ask endpoint.
// Callers must return the stored domain and its verification status from persistent
// storage; an error or unverified status is fail-closed.
type CaddyDomainLookup interface {
	LookupCaddyDomain(ctx context.Context, domain string) (storedDomain string, status customdomain.Status, err error)
}

// CaddyAskDependencies configures the internal Caddy ask handler.
// A nil lookup denies every domain: the endpoint must never silently allow all domains.
type CaddyAskDependencies struct {
	Lookup   CaddyDomainLookup
	Client   *ent.Client
	Subnet   string
	Now      func() time.Time
	Fallback http.Handler
}

// NewCaddyAskHandler builds the fail-closed GET /paas/caddy/ask/{token}?domain= handler.
// It reads MW_CADDY_ASK_TOKEN directly and compares the path token in constant time.
func NewCaddyAskHandler(deps CaddyAskDependencies) http.Handler {
	if deps.Fallback != nil {
		return deps.Fallback
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")

		if r.Method != http.MethodGet {
			writeCaddyDeny(w, http.StatusBadRequest, "invalid method")
			return
		}

		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) != 4 || parts[0] != "paas" || parts[1] != "caddy" || parts[2] != "ask" || parts[3] == "" {
			writeCaddyDeny(w, http.StatusBadRequest, "invalid path")
			return
		}

		domain := normalizeAskDomain(r.URL.Query().Get("domain"))
		if !validAskDomain(domain) {
			writeCaddyDeny(w, http.StatusBadRequest, "invalid domain")
			return
		}

		expectedToken := strings.TrimSpace(os.Getenv("MW_CADDY_ASK_TOKEN"))
		if expectedToken == "" || constantTimeTokenEqual(parts[3], expectedToken) == 0 {
			writeCaddyDeny(w, http.StatusForbidden, "invalid token")
			return
		}

		subnet := strings.TrimSpace(deps.Subnet)
		if subnet == "" {
			subnet = strings.TrimSpace(os.Getenv("MW_CONTROL_SUBNET"))
		}
		if !requestFromSubnet(r, subnet) {
			writeCaddyDeny(w, http.StatusForbidden, "source not in control subnet")
			return
		}

		ctx := r.Context()
		if deps.Now != nil {
			ctx = context.WithValue(ctx, caddyAskNowKey{}, deps.Now())
		}
		storedDomain, status, err := lookupCaddyDomain(ctx, deps, domain)
		if err != nil || status != customdomain.StatusVerified || normalizeAskDomain(storedDomain) != domain {
			writeCaddyDeny(w, http.StatusForbidden, "domain not allowed")
			return
		}

		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"allowed": true,
			"domain":  domain,
		})
	})
}

type caddyAskNowKey struct{}

func lookupCaddyDomain(ctx context.Context, deps CaddyAskDependencies, domain string) (string, customdomain.Status, error) {
	if deps.Lookup != nil {
		return deps.Lookup.LookupCaddyDomain(ctx, domain)
	}
	if deps.Client == nil {
		return "", "", errors.New("caddy ask: no domain lookup configured")
	}
	record, err := deps.Client.CustomDomain.Query().Where(customdomain.DomainEqualFold(domain)).Only(ctx)
	if err != nil {
		return "", "", err
	}
	return record.Domain, record.Status, nil
}

// OpenCaddyEntClient opens a migrated Ent/DB client for the ask endpoint.
func OpenCaddyEntClient(dialectName, dataSourceName string) (*ent.Client, error) {
	switch dialectName {
	case dialect.SQLite, dialect.Postgres:
	default:
		return nil, errors.New("caddy ask: unsupported database dialect")
	}
	return ent.Open(dialectName, dataSourceName)
}

// ============================================================================
// Ent-backed CaddyDomainLookup implementation
// ============================================================================

// EntCaddyLookup implements CaddyDomainLookup using an Ent client.
// It queries CustomDomain entities per-request (no in-memory cache).
type EntCaddyLookup struct {
	Client *ent.Client
}

func (e EntCaddyLookup) LookupCaddyDomain(ctx context.Context, domain string) (string, customdomain.Status, error) {
	if e.Client == nil {
		return "", "", errors.New("caddy ask: no Ent client configured")
	}
	record, err := e.Client.CustomDomain.Query().Where(customdomain.DomainEqualFold(domain)).Only(ctx)
	if err != nil {
		return "", "", err
	}
	return record.Domain, record.Status, nil
}

// ============================================================================
// Routes(deps) — dependency-injected route matrix
// ============================================================================

// RoutesDeps holds all dependencies needed to wire real handlers.
// Any nil field means the corresponding route is fail-closed (placeholder).
type RoutesDeps struct {
	Client        *ent.Client
	Authenticator auth.Authenticator
	SetupService  interface {
		NeedsSetup(context.Context) (bool, error)
	}
	Flags config.ActivationFlags
}

// Routes returns the v2.1 route matrix with real handlers wired when deps are provided.
// If a dependency is nil, the route falls back to a placeholder/fail-closed handler.
func Routes(deps RoutesDeps) []Route {
	publicJSON := func(status int, value any) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(value)
		})
	}

	// Caddy ask handler
	caddyHandler := publicJSON(http.StatusOK, map[string]bool{"allow": true})
	if deps.Flags.V21Enabled && deps.Flags.DynamicCaddyEnabled && deps.Client != nil {
		caddyDeps := CaddyAskDependencies{
			Lookup:   EntCaddyLookup{Client: deps.Client},
			Client:   deps.Client,
			Subnet:   "", // Will be filled from config in app.go
			Now:      time.Now,
			Fallback: nil,
		}
		caddyHandler = NewCaddyAskHandler(caddyDeps)
	} else if deps.Flags.V21Enabled && !deps.Flags.DynamicCaddyEnabled {
		// V21 on but DynamicCaddy off -> permissive placeholder (contract §1 rule 2)
		caddyHandler = publicJSON(http.StatusOK, map[string]bool{"allow": true})
	} else {
		// V21 off -> fail-closed (shouldn't be reached due to flag gating, but safe)
		caddyHandler = publicJSON(http.StatusForbidden, map[string]string{"error": "dynamic caddy disabled"})
	}

	// Root handler
	// Serves "/" with behavior determined by feature flags per the API contract:
	// - V21 on + MWUI on: placeholder (replaced by SPAHandler in Server options)
	// - V21 on + MWUI off: 404 per contract rule (§4, rule 3)
	// - V21 off: legacy-style 200 OK (for DefaultRoutes / backward compatibility)
	rootHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// V21 on but MWUI off → / returns 404 per contract (§4 rule 3)
		if deps.Flags.V21Enabled && !deps.Flags.MWUIEmbeddedEnabled {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// V21 on but MWUI on → SPA serving will be handled by a dedicated handler in app.go
		if deps.Flags.V21Enabled && deps.Flags.MWUIEmbeddedEnabled {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			return
		}
		// V21 off or other cases: legacy-style 200 OK (for DefaultRoutes / backward compatibility)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
	})

	return []Route{
		{Pattern: "GET /health", Access: auth.AccessPublic, Handler: publicJSON(http.StatusOK, map[string]string{"status": "ok"})},
		{Pattern: "GET /healthz", Access: auth.AccessPublic, Handler: publicJSON(http.StatusOK, map[string]string{"status": "ok"})},
		{Pattern: "GET /api/auth/status", Access: auth.AccessPublic, Handler: publicJSON(http.StatusOK, map[string]bool{"setupRequired": false})},
		{Pattern: "POST /api/auth/setup", Access: auth.AccessSetup, Handler: publicJSON(http.StatusForbidden, map[string]string{"error": "setup not available"})},
		{Pattern: "GET /paas/caddy/ask/{token}", Access: auth.AccessCaddyAsk, Handler: caddyHandler},
		{Pattern: "GET /paas/{path...}", Access: auth.AccessRIDTenant, Handler: http.NotFoundHandler()},
		{Pattern: "POST /paas/{path...}", Access: auth.AccessPrivileged, Handler: http.NotFoundHandler()},
		{Pattern: "GET /api/paas/{path...}", Access: auth.AccessWebSession, Handler: http.NotFoundHandler()},
		{Pattern: "POST /api/paas/{path...}", Access: auth.AccessWebSession, Handler: http.NotFoundHandler()},
		{Pattern: "GET /isp/{path...}", Access: auth.AccessAuthenticated, Handler: http.NotFoundHandler()},
		{Pattern: "POST /isp/{path...}", Access: auth.AccessPrivileged, Handler: http.NotFoundHandler()},
		{Pattern: "POST /a2a/delegate", Access: auth.AccessA2APeer, Handler: http.NotFoundHandler()},
		{Pattern: "POST /paas/webhooks/github/{path...}", Access: auth.AccessWebhookSignature, Handler: http.NotFoundHandler()},
		{Pattern: "/", Access: auth.AccessPublic, Handler: rootHandler},
	}
}

// DefaultRoutes returns the v2.1 route matrix with zero deps (fail-closed placeholders).
// Kept for backward compatibility with existing tests.
func DefaultRoutes() []Route {
	return Routes(RoutesDeps{})
}

func writeCaddyDeny(w http.ResponseWriter, status int, reason string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": reason})
}

func constantTimeTokenEqual(presented, expected string) int {
	if len(presented) != len(expected) {
		// Still perform a constant-time comparison to avoid an obvious length oracle.
		subtle.ConstantTimeCompare([]byte(presented), []byte(expected))
		return 0
	}
	return subtle.ConstantTimeCompare([]byte(presented), []byte(expected))
}

func requestFromSubnet(r *http.Request, subnet string) bool {
	if subnet == "" {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	_, network, err := net.ParseCIDR(subnet)
	return err == nil && network.Contains(ip)
}

func normalizeAskDomain(domain string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
}

func validAskDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 || domain[0] == '.' || strings.Contains(domain, "..") {
		return false
	}
	if ip := net.ParseIP(domain); ip != nil {
		return true
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, b := range []byte(label) {
			if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func buildMux(authenticator auth.Authenticator, routes []Route) *http.ServeMux {
	mux := http.NewServeMux()
	// Deduplicate by Pattern (last registration wins) to prevent net/http ServeMux
	// duplicate registration panics when activation routes override base placeholders.
	dedup := make([]Route, 0, len(routes))
	indexByPattern := make(map[string]int, len(routes))
	for _, rt := range routes {
		if rt.Pattern == "" || rt.Handler == nil {
			continue
		}
		if idx, exists := indexByPattern[rt.Pattern]; exists {
			dedup[idx] = rt
		} else {
			indexByPattern[rt.Pattern] = len(dedup)
			dedup = append(dedup, rt)
		}
	}
	for _, rt := range dedup {
		mux.Handle(rt.Pattern, rewriteUIPrefix(enforceAccess(rt.Access, authenticator, rt.Handler)))
	}
	return mux
}
