package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"
)

// AccessClass defines the canonical authorization classes for the single route matrix.
type AccessClass string

const (
	AccessPublic           AccessClass = "public"
	AccessAuthenticated    AccessClass = "authenticated"
	AccessPrivileged       AccessClass = "privileged"
	AccessRIDTenant        AccessClass = "rid_tenant"
	AccessWebSession       AccessClass = "web_session"
	AccessSetup            AccessClass = "setup"
	AccessCaddyAsk         AccessClass = "caddy_ask"
	AccessWebhookSignature AccessClass = "webhook_signature"
	AccessA2APeer          AccessClass = "a2a_peer"
)

// Viewer represents the authenticated principal injected into context.Context.
// Ent privacy policies read Viewer from context to enforce tenant_id isolation and RBAC.
type Viewer struct {
	Subject   string // mw-rid OIDC subject or local break-glass user ID
	TenantID  string
	AgencyID  string
	PlanTier  string
	Role      string
	IsSystem  bool
	AuthClass AccessClass
}

type viewerContextKey struct{}

// WithViewer attaches a Viewer to ctx.
func WithViewer(ctx context.Context, v Viewer) context.Context {
	return context.WithValue(ctx, viewerContextKey{}, v)
}

// ViewerFromContext retrieves the Viewer from ctx.
func ViewerFromContext(ctx context.Context) (Viewer, bool) {
	v, ok := ctx.Value(viewerContextKey{}).(Viewer)
	return v, ok
}

// ErrUnauthenticated indicates missing or invalid credentials.
var ErrUnauthenticated = errors.New("unauthenticated")

// ErrForbidden indicates valid identity lacking permission for the requested resource.
var ErrForbidden = errors.New("forbidden")

// Authenticator validates incoming requests and resolves a Viewer.
type Authenticator interface {
	VerifyRIDToken(ctx context.Context, rawToken string) (Viewer, error)
	VerifySession(ctx context.Context, cookieValue string) (Viewer, error)
	VerifyCaddyAskToken(token string) bool
}

// FailClosedAuthenticator is the production Authenticator composition.
// It contains instance-local configuration only and rejects incomplete auth data.
type FailClosedAuthenticator struct {
	oidc       *OIDCProvider
	sessions   *SessionManager
	caddyToken []byte
}

func NewFailClosedAuthenticator(oidc OIDCConfig, sessionSecret, caddyAskToken string) *FailClosedAuthenticator {
	a := &FailClosedAuthenticator{
		oidc:       NewOIDCProvider(oidc),
		caddyToken: []byte(caddyAskToken),
	}
	if len([]byte(sessionSecret)) >= 32 {
		a.sessions = NewSessionManager([]byte(sessionSecret))
	}
	return a
}

func (a *FailClosedAuthenticator) VerifyRIDToken(ctx context.Context, rawToken string) (Viewer, error) {
	if a == nil || a.oidc == nil || strings.TrimSpace(rawToken) == "" {
		return Viewer{}, ErrUnauthenticated
	}
	return a.oidc.VerifyIDToken(ctx, rawToken)
}

func (a *FailClosedAuthenticator) VerifySession(ctx context.Context, cookieValue string) (Viewer, error) {
	if a == nil || a.sessions == nil || strings.TrimSpace(cookieValue) == "" {
		return Viewer{}, ErrUnauthenticated
	}
	return a.sessions.Verify(ctx, cookieValue)
}

func (a *FailClosedAuthenticator) VerifyCaddyAskToken(token string) bool {
	if a == nil || len(a.caddyToken) == 0 || strings.TrimSpace(token) == "" {
		return false
	}
	got := []byte(token)
	return len(got) == len(a.caddyToken) && subtle.ConstantTimeCompare(got, a.caddyToken) == 1
}
