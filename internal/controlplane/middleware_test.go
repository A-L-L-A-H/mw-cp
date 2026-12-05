package controlplane

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"moonwitness-control-plane/internal/auth"
)

type fakeAuthenticator struct{}

func (fakeAuthenticator) VerifyRIDToken(_ context.Context, raw string) (auth.Viewer, error) {
	if raw != "valid-rid" {
		return auth.Viewer{}, auth.ErrUnauthenticated
	}
	return auth.Viewer{Subject: "rid-user", TenantID: "tenant-1", Role: "owner", AuthClass: auth.AccessRIDTenant}, nil
}

func (fakeAuthenticator) VerifySession(_ context.Context, cookie string) (auth.Viewer, error) {
	if cookie != "valid-session" {
		return auth.Viewer{}, auth.ErrUnauthenticated
	}
	return auth.Viewer{Subject: "session-user", Role: "owner", AuthClass: auth.AccessWebSession}, nil
}

func (fakeAuthenticator) VerifyCaddyAskToken(token string) bool { return token == "valid-caddy" }

func TestPublicRouteDoesNotRequireCredentials(t *testing.T) {
	called := false
	h := enforceAccess(auth.AccessPublic, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { called = true; w.WriteHeader(http.StatusOK) }))
	r := httptest.NewRequest(http.MethodGet, "/health", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !called || w.Code != http.StatusOK {
		t.Fatalf("public route bypass failed: called=%v code=%d", called, w.Code)
	}
}

func TestRIDRouteRejectsMissingAndInjectsViewer(t *testing.T) {
	h := enforceAccess(auth.AccessRIDTenant, fakeAuthenticator{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		viewer, ok := auth.ViewerFromContext(r.Context())
		if !ok || viewer.TenantID != "tenant-1" {
			t.Errorf("viewer not injected: %+v %v", viewer, ok)
		}
		w.WriteHeader(http.StatusOK)
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/paas/apps", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing RID got %d", w.Code)
	}

	r := httptest.NewRequest(http.MethodGet, "/paas/apps", nil)
	r.Header.Set("X-MW-RID-Token", "valid-rid")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("valid RID got %d", w.Code)
	}
}

func TestWebSessionRequiresCookieAndCSRFForMutation(t *testing.T) {
	h := enforceAccess(auth.AccessWebSession, fakeAuthenticator{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/paas/apps", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing session got %d", w.Code)
	}

	r := httptest.NewRequest(http.MethodPost, "/api/paas/apps", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "valid-session"})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("mutating session without CSRF got %d", w.Code)
	}
}

func TestPrivilegedRejectsNonOwnerAndCaddyRequiresPathToken(t *testing.T) {
	h := enforceAccess(auth.AccessPrivileged, fakeAuthenticator{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/paas/apps/deploy", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing privileged identity got %d", w.Code)
	}

	caddy := enforceAccess(auth.AccessCaddyAsk, fakeAuthenticator{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	r := httptest.NewRequest(http.MethodGet, "/paas/caddy/ask/invalid", nil)
	r.RemoteAddr = "172.18.0.20:1234"
	t.Setenv("MW_CONTROL_SUBNET", "172.18.0.0/16")
	w = httptest.NewRecorder()
	caddy.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("invalid caddy token got %d", w.Code)
	}
}

func TestAllProtectedClassesFailClosedWithoutCredentials(t *testing.T) {
	classes := []auth.AccessClass{auth.AccessAuthenticated, auth.AccessPrivileged, auth.AccessRIDTenant, auth.AccessWebSession, auth.AccessSetup, auth.AccessCaddyAsk, auth.AccessWebhookSignature, auth.AccessA2APeer}
	for _, class := range classes {
		t.Run(string(class), func(t *testing.T) {
			called := false
			h := enforceAccess(class, nil, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/protected", nil))
			if called || w.Code < http.StatusBadRequest {
				t.Fatalf("class %q reached handler or returned success: called=%v status=%d", class, called, w.Code)
			}
		})
	}
}

func TestWebhookRequiresValidHMAC(t *testing.T) {
	secret := "webhook-secret"
	t.Setenv("MW_GITHUB_WEBHOOK_SECRET", secret)
	body := []byte(`{"action":"push"}`)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	r := httptest.NewRequest(http.MethodPost, "/paas/webhooks/github/test", bytes.NewReader(body))
	r.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	if !validWebhookSignature(r) {
		t.Fatal("valid HMAC rejected")
	}
	bad := httptest.NewRequest(http.MethodPost, "/paas/webhooks/github/test", strings.NewReader("tampered"))
	bad.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	if validWebhookSignature(bad) {
		t.Fatal("tampered payload accepted")
	}
}

type memberAuthenticator struct{ fakeAuthenticator }

func (memberAuthenticator) VerifyRIDToken(_ context.Context, raw string) (auth.Viewer, error) {
	if raw != "valid-rid" {
		return auth.Viewer{}, auth.ErrUnauthenticated
	}
	return auth.Viewer{Subject: "rid-member", TenantID: "tenant-1", Role: "member"}, nil
}

func TestPrivilegedRejectsMemberRole(t *testing.T) {
	h := enforceAccess(auth.AccessPrivileged, memberAuthenticator{}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("member reached privileged handler") }))
	r := httptest.NewRequest(http.MethodPost, "/paas/apps/deploy", nil)
	r.Header.Set("X-MW-RID-Token", "valid-rid")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("member privileged request got %d", w.Code)
	}
}
