package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	sessionTokenVersion = 1
	sessionNonceBytes   = 16

	// DefaultSessionIdleTTL is the 12-hour idle expiry for web sessions.
	DefaultSessionIdleTTL = 12 * time.Hour

	// CSRFCookieName is the non-HttpOnly cookie the SPA reads on load.
	CSRFCookieName = "mw_csrf_token"
	// CSRFHeaderName carries the token on every mutating request.
	CSRFHeaderName = "X-CSRF-Token"
	// SessionCookieName is the signed, HttpOnly web session cookie.
	SessionCookieName = "mw_paas_session"
)

// SessionManager issues and verifies signed web session cookies.
// Replaces legacy sessionSigningKey(adminToken) with dedicated MW_SESSION_SECRET.
type SessionManager struct {
	signingKey []byte
	idleTTL    time.Duration
}

// NewSessionManager creates a SessionManager with the provided dedicated signing key.
func NewSessionManager(signingKey []byte) *SessionManager {
	return &SessionManager{signingKey: signingKey, idleTTL: DefaultSessionIdleTTL}
}

// sessionPayload is the signed, base64url-encoded session body.
type sessionPayload struct {
	Version   int    `json:"v"`
	Subject   string `json:"sub"`
	TenantID  string `json:"tid,omitempty"`
	AgencyID  string `json:"aid,omitempty"`
	PlanTier  string `json:"plan,omitempty"`
	Role      string `json:"role"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
	Nonce     string `json:"nonce"`
}

// NewRandomSecret returns a cryptographically secure hex secret of byteLen bytes.
func NewRandomSecret(byteLen int) (string, error) {
	if byteLen < 16 {
		byteLen = 32
	}
	buf := make([]byte, byteLen)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("crypto rand: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// GenerateCSRFToken mints a fresh 32-byte hex CSRF token (64 hex chars).
func GenerateCSRFToken() (string, error) {
	return NewRandomSecret(32)
}

// SetSessionCookie writes the signed, HttpOnly session cookie (12h).
func SetSessionCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(DefaultSessionIdleTTL.Seconds()),
	})
}

// ClearSessionCookie invalidates the session cookie on logout.
func ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// SetCSRFCookie issues the SPA-readable CSRF cookie on login/setup.
func SetCSRFCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    token,
		Path:     "/",
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		// Deliberately not HttpOnly: the SPA reads this value to set X-CSRF-Token.
	})
}

// ClearCSRFCookie invalidates the CSRF token on logout.
func ClearCSRFCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// Issue creates a signed, self-contained session token (format: body.signature).
// The body is base64url JSON; the signature is HMAC-SHA256 over the body using
// MW_SESSION_SECRET. No viewer data is trusted from the request.
func (m *SessionManager) Issue(ctx context.Context, v Viewer) (string, error) {
	if len(m.signingKey) < 32 {
		return "", errors.New("session signing key must be at least 32 bytes")
	}
	if strings.TrimSpace(v.Subject) == "" {
		return "", ErrUnauthenticated
	}
	nonce := make([]byte, sessionNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("nonce: %w", err)
	}
	now := time.Now().UTC()
	ttl := m.idleTTL
	if ttl <= 0 {
		ttl = DefaultSessionIdleTTL
	}
	p := sessionPayload{
		Version:   sessionTokenVersion,
		Subject:   v.Subject,
		TenantID:  v.TenantID,
		AgencyID:  v.AgencyID,
		PlanTier:  v.PlanTier,
		Role:      v.Role,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
		Nonce:     hex.EncodeToString(nonce),
	}
	body, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("marshal session: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(body)
	mac := hmac.New(sha256.New, m.signingKey)
	_, _ = mac.Write([]byte(encoded))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encoded + "." + sig, nil
}

// Verify validates the HMAC signature, version, and expiry, then returns the Viewer.
func (m *SessionManager) Verify(ctx context.Context, cookieValue string) (Viewer, error) {
	if len(m.signingKey) < 32 {
		return Viewer{}, errors.New("session signing key must be at least 32 bytes")
	}
	parts := strings.Split(cookieValue, ".")
	if len(parts) != 2 {
		return Viewer{}, ErrUnauthenticated
	}
	mac := hmac.New(sha256.New, m.signingKey)
	_, _ = mac.Write([]byte(parts[0]))
	want := mac.Sum(nil)
	got, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(got, want) {
		return Viewer{}, ErrUnauthenticated
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Viewer{}, ErrUnauthenticated
	}
	var p sessionPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return Viewer{}, ErrUnauthenticated
	}
	if p.Version != sessionTokenVersion || p.Subject == "" || p.ExpiresAt <= time.Now().UTC().Unix() {
		return Viewer{}, ErrUnauthenticated
	}
	return Viewer{
		Subject:   p.Subject,
		TenantID:  p.TenantID,
		AgencyID:  p.AgencyID,
		PlanTier:  p.PlanTier,
		Role:      p.Role,
		AuthClass: AccessWebSession,
	}, nil
}

// HashSetupToken returns the SHA-256 hex digest stored for a raw setup token.
func HashSetupToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateRawSetupToken mints a high-entropy one-time setup token.
func GenerateRawSetupToken() (string, error) {
	return NewRandomSecret(32)
}
