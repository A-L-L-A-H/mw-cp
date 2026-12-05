package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// OIDCConfig configures mw-rid OIDC / PKCE login and JWKS verification.
type OIDCConfig struct {
	Issuer   string
	JWKSURL  string
	ClientID string
}

// ErrInvalidOIDCConfig indicates an incomplete or malformed OIDC configuration.
var ErrInvalidOIDCConfig = errors.New("invalid OIDC configuration")

// jwk is the subset of a JSON Web Key needed for RS256/ES256 verification.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwks struct {
	Keys []jwk `json:"keys"`
}

type idTokenClaims struct {
	Iss  string `json:"iss"`
	Sub  string `json:"sub"`
	Aud  any    `json:"aud"`
	Exp  int64  `json:"exp"`
	Iat  int64  `json:"iat"`
	TID  string `json:"tenant_id"`
	AID  string `json:"agency_id"`
	Plan string `json:"plan_tier"`
	Role string `json:"role"`
}

// OIDCProvider manages mw-rid OIDC discovery, JWKS caching with rotation,
// and verification of ID tokens (RS256 via crypto/rsa, ES256 via crypto/ecdsa).
type OIDCProvider struct {
	cfg     OIDCConfig
	client  *http.Client
	mu      sync.RWMutex
	keys    map[string]jwk
	cacheAt time.Time
}

// NewOIDCProvider constructs an OIDCProvider.
func NewOIDCProvider(cfg OIDCConfig) *OIDCProvider {
	return &OIDCProvider{cfg: cfg, client: &http.Client{Timeout: 5 * time.Second}, keys: map[string]jwk{}}
}

// refreshJWKS fetches and caches signing keys from the configured JWKS URL.
func (p *OIDCProvider) refreshJWKS(ctx context.Context) error {
	if strings.TrimSpace(p.cfg.JWKSURL) == "" {
		return ErrInvalidOIDCConfig
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.cfg.JWKSURL, nil)
	if err != nil {
		return fmt.Errorf("jwks request: %w", err)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("jwks fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	var set jwks
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return fmt.Errorf("jwks decode: %w", err)
	}
	keys := make(map[string]jwk, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kid != "" {
			keys[k.Kid] = k
		}
	}
	p.mu.Lock()
	p.keys, p.cacheAt = keys, time.Now()
	p.mu.Unlock()
	return nil
}

// VerifyIDToken validates a raw JWT signature (RS256/ES256), issuer, expiry,
// and audience, then maps claims to a Viewer. It re-fetches JWKS once on unknown kid.
func (p *OIDCProvider) VerifyIDToken(ctx context.Context, rawToken string) (Viewer, error) {
	if p == nil || strings.TrimSpace(p.cfg.JWKSURL) == "" || strings.TrimSpace(p.cfg.Issuer) == "" {
		return Viewer{}, ErrInvalidOIDCConfig
	}
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return Viewer{}, ErrUnauthenticated
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Viewer{}, ErrUnauthenticated
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return Viewer{}, ErrUnauthenticated
	}
	if header.Alg != "RS256" && header.Alg != "ES256" {
		return Viewer{}, fmt.Errorf("%w: unsupported alg %q", ErrUnauthenticated, header.Alg)
	}

	verify := func() error {
		p.mu.RLock()
		key, ok := p.keys[header.Kid]
		fresh := time.Since(p.cacheAt) < 5*time.Minute
		p.mu.RUnlock()
		if !ok || !fresh {
			if err := p.refreshJWKS(ctx); err != nil {
				return err
			}
			p.mu.RLock()
			key, ok = p.keys[header.Kid]
			p.mu.RUnlock()
			if !ok {
				return fmt.Errorf("%w: unknown key id", ErrUnauthenticated)
			}
		}
		return verifyJWTSignature(header.Alg, key, parts[0]+"."+parts[1], parts[2])
	}
	if err := verify(); err != nil {
		return Viewer{}, err
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Viewer{}, ErrUnauthenticated
	}
	var claims idTokenClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return Viewer{}, ErrUnauthenticated
	}
	if claims.Iss != p.cfg.Issuer || claims.Sub == "" || claims.Exp <= time.Now().Unix() {
		return Viewer{}, ErrUnauthenticated
	}
	if p.cfg.ClientID != "" && !audienceContains(claims.Aud, p.cfg.ClientID) {
		return Viewer{}, ErrUnauthenticated
	}
	role := claims.Role
	if role == "" {
		role = "member"
	}
	return Viewer{
		Subject:   claims.Sub,
		TenantID:  claims.TID,
		AgencyID:  claims.AID,
		PlanTier:  claims.Plan,
		Role:      role,
		AuthClass: AccessRIDTenant,
	}, nil
}

func audienceContains(aud any, want string) bool {
	switch v := aud.(type) {
	case string:
		return v == want
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

// PKCEChallenge returns the S256 challenge for a verifier.
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// NewPKCEVerifier returns a high-entropy PKCE code verifier.
func NewPKCEVerifier() (string, error) { return NewRandomSecret(32) }

// constantTimeStringCompare is exported for route middleware use.
func constantTimeStringCompare(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}
