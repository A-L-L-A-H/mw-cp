package auth

import (
	"context"
	"crypto/hmac"
	"errors"

	ridsdk "github.com/moonwitness/rid-sdk-go"
)

// OIDCConfig configures mw-rid OIDC / PKCE login and JWKS verification.
// It is an alias of the shared Go SDK config so downstream services use one shape.
type OIDCConfig = ridsdk.OIDCConfig

// ErrInvalidOIDCConfig is re-exported for callers that previously used this package.
var ErrInvalidOIDCConfig = ridsdk.ErrInvalidOIDCConfig

// OIDCProvider delegates JWKS caching and signature verification to the shared
// rid-sdk-go module, then maps the SDK Viewer into this package's Viewer type.
type OIDCProvider struct {
	inner *ridsdk.OIDCProvider
}

// NewOIDCProvider constructs an OIDCProvider backed by the shared Go SDK.
func NewOIDCProvider(cfg OIDCConfig) *OIDCProvider {
	return &OIDCProvider{inner: ridsdk.NewOIDCProvider(cfg)}
}

// VerifyIDToken validates a raw JWT signature (RS256/ES256), issuer, expiry,
// and audience, then maps claims to a Viewer. It re-fetches JWKS once on unknown kid.
func (p *OIDCProvider) VerifyIDToken(ctx context.Context, rawToken string) (Viewer, error) {
	if p == nil || p.inner == nil {
		return Viewer{}, ErrUnauthenticated
	}
	verified, err := p.inner.VerifyIDToken(ctx, rawToken)
	if err != nil {
		if errors.Is(err, ridsdk.ErrUnauthenticated) || errors.Is(err, ridsdk.ErrInvalidOIDCConfig) {
			return Viewer{}, ErrUnauthenticated
		}
		return Viewer{}, err
	}
	return Viewer{
		Subject:   verified.Subject,
		TenantID:  verified.TenantID,
		AgencyID:  verified.AgencyID,
		PlanTier:  verified.PlanTier,
		Role:      verified.Role,
		AuthClass: AccessRIDTenant,
	}, nil
}

// PKCEChallenge returns the S256 challenge for a verifier.
func PKCEChallenge(verifier string) string {
	return ridsdk.PKCEChallenge(verifier)
}

// NewPKCEVerifier returns a high-entropy PKCE code verifier.
func NewPKCEVerifier() (string, error) {
	return ridsdk.NewPKCEVerifier()
}

// constantTimeStringCompare is exported for route middleware use.
func constantTimeStringCompare(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}
