package controlplane

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strings"

	"moonwitness-control-plane/internal/auth"
)

const (
	ridTokenHeader   = "X-MW-RID-Token"
	sessionCookie    = "mw_paas_session"
	setupTokenHeader = "X-MW-Setup-Token"
)

// enforceAccess fails closed for every non-public AccessClass.
func enforceAccess(class auth.AccessClass, authenticator auth.Authenticator, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if next == nil {
			http.NotFound(w, r)
			return
		}
		switch class {
		case auth.AccessPublic:
			next.ServeHTTP(w, r)
		case auth.AccessRIDTenant:
			viewer, err := verifyRIDRequest(r, authenticator)
			if err != nil {
				unauthorized(w)
				return
			}
			next.ServeHTTP(w, r.WithContext(auth.WithViewer(r.Context(), viewer)))
		case auth.AccessWebSession:
			cookie, err := r.Cookie(sessionCookie)
			if err != nil || authenticator == nil {
				unauthorized(w)
				return
			}
			viewer, err := authenticator.VerifySession(r.Context(), cookie.Value)
			if err != nil || viewer.Subject == "" {
				unauthorized(w)
				return
			}
			if isMutating(r.Method) && !validSessionMutation(r) {
				forbiddenCSRF(w)
				return
			}
			next.ServeHTTP(w, r.WithContext(auth.WithViewer(r.Context(), viewer)))
		case auth.AccessSetup:
			if !validSetupRequest(r) {
				forbidden(w)
				return
			}
			next.ServeHTTP(w, r)
		case auth.AccessCaddyAsk:
			if !validCaddyRequest(r, authenticator) {
				forbidden(w)
				return
			}
			next.ServeHTTP(w, r)
		case auth.AccessAuthenticated, auth.AccessPrivileged:
			viewer, ok := verifyIdentityRequest(r, authenticator)
			if !ok {
				unauthorized(w)
				return
			}
			if class == auth.AccessPrivileged && viewer.Role != "owner" && viewer.Role != "admin" && !viewer.IsSystem {
				forbidden(w)
				return
			}
			next.ServeHTTP(w, r.WithContext(auth.WithViewer(r.Context(), viewer)))
		case auth.AccessWebhookSignature:
			if !validWebhookSignature(r) {
				unauthorized(w)
				return
			}
			next.ServeHTTP(w, r)
		case auth.AccessA2APeer:
			if !validA2APeer(r) {
				unauthorized(w)
				return
			}
			next.ServeHTTP(w, r)
		default:
			unauthorized(w)
		}
	})
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": "unauthorized",
		"code":  "UNAUTHORIZED",
	})
}

func forbidden(w http.ResponseWriter) {
	forbiddenWithCode(w, "forbidden", "FORBIDDEN")
}

func forbiddenCSRF(w http.ResponseWriter) {
	forbiddenWithCode(w, "invalid CSRF token", "CSRF_INVALID")
}

func forbiddenWithCode(w http.ResponseWriter, message, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message, "code": code})
}

func verifyRIDRequest(r *http.Request, authenticator auth.Authenticator) (auth.Viewer, error) {
	if authenticator == nil {
		return auth.Viewer{}, auth.ErrUnauthenticated
	}
	raw := strings.TrimSpace(r.Header.Get(ridTokenHeader))
	if raw == "" {
		authz := r.Header.Get("Authorization")
		if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
			raw = strings.TrimSpace(authz[7:])
		}
	}
	if raw == "" {
		return auth.Viewer{}, auth.ErrUnauthenticated
	}
	viewer, err := authenticator.VerifyRIDToken(r.Context(), raw)
	if err != nil || strings.TrimSpace(viewer.Subject) == "" || strings.TrimSpace(viewer.TenantID) == "" {
		return auth.Viewer{}, auth.ErrUnauthenticated
	}
	return viewer, nil
}

func verifyIdentityRequest(r *http.Request, authenticator auth.Authenticator) (auth.Viewer, bool) {
	viewer, err := verifyRIDRequest(r, authenticator)
	if err == nil {
		return viewer, true
	}
	cookie, err := r.Cookie(sessionCookie)
	if err == nil && authenticator != nil {
		viewer, err = authenticator.VerifySession(r.Context(), cookie.Value)
		if err == nil && viewer.Subject != "" {
			if isMutating(r.Method) && !validSessionMutation(r) {
				return auth.Viewer{}, false
			}
			return viewer, true
		}
	}
	if os.Getenv("MW_ALLOW_LEGACY_TOKEN") == "1" {
		expected := strings.TrimSpace(os.Getenv("MW_ADMIN_TOKEN"))
		presented := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if expected != "" && presented != "" && subtle.ConstantTimeCompare([]byte(presented), []byte(expected)) == 1 {
			return auth.Viewer{Subject: "legacy-admin", Role: "owner", IsSystem: true, AuthClass: auth.AccessAuthenticated}, true
		}
	}
	return auth.Viewer{}, false
}

func isMutating(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func validSessionMutation(r *http.Request) bool {
	if r.Header.Get("X-CSRF-Token") == "" {
		return false
	}
	origin := r.Header.Get("Origin")
	return origin == "" || sameOrigin(r, origin)
}

func sameOrigin(r *http.Request, origin string) bool {
	origin = strings.TrimSuffix(strings.TrimSpace(origin), "/")
	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	if v := r.Header.Get("X-Forwarded-Proto"); v != "" {
		proto = strings.TrimSpace(strings.Split(v, ",")[0])
	}
	return strings.EqualFold(origin, proto+"://"+r.Host)
}

func validSetupRequest(r *http.Request) bool {
	// Per #316 ruling: middleware is a no-op pass-through for POST /api/auth/setup.
	// The handler is authoritative and validates the token via SetupService.
	return r.Method == http.MethodPost
}

func validCaddyRequest(r *http.Request, authenticator auth.Authenticator) bool {
	if r.Method != http.MethodGet || authenticator == nil || !privateSubnetAllowed(r) {
		return false
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 4 || parts[0] != "paas" || parts[1] != "caddy" || parts[2] != "ask" {
		return false
	}
	return authenticator.VerifyCaddyAskToken(parts[3])
}

func privateSubnetAllowed(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	cidr := strings.TrimSpace(os.Getenv("MW_CONTROL_SUBNET"))
	if cidr == "" {
		return false
	}
	_, network, err := net.ParseCIDR(cidr)
	return err == nil && network.Contains(ip)
}

func validWebhookSignature(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	secret := strings.TrimSpace(os.Getenv("MW_GITHUB_WEBHOOK_SECRET"))
	if secret == "" {
		return false
	}
	presented := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("X-Hub-Signature-256")), "sha256=")
	got, err := hex.DecodeString(presented)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	return hmac.Equal(got, mac.Sum(nil))
}

func validA2APeer(r *http.Request) bool {
	if r.Method != http.MethodPost || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || !validPrivateMeshAddress(r.RemoteAddr) {
		return false
	}
	pin, err := hex.DecodeString(strings.TrimSpace(os.Getenv("MW_A2A_PEER_SPKI_SHA256")))
	if err != nil || len(pin) != sha256.Size {
		return false
	}
	got := sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	return subtle.ConstantTimeCompare(pin, got[:]) == 1
}

func validPrivateMeshAddress(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback()
}

// rewriteUIPrefix rewrites /api/paas/* into /paas/* on one mux.
func rewriteUIPrefix(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/paas/") {
			r.URL.Path = "/paas/" + strings.TrimPrefix(r.URL.Path, "/api/paas/")
		}
		next.ServeHTTP(w, r)
	})
}
