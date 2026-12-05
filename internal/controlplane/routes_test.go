package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"moonwitness-control-plane/ent/customdomain"
)

type caddyAskLookupFunc func(ctx context.Context, domain string) (string, customdomain.Status, error)

func (f caddyAskLookupFunc) LookupCaddyDomain(ctx context.Context, domain string) (string, customdomain.Status, error) {
	return f(ctx, domain)
}

type caddyAskResponseBody struct {
	Allowed bool   `json:"allowed"`
	Domain  string `json:"domain"`
	Error   string `json:"error"`
}

func caddyAskRequest(method, path, token, domain, remoteAddr string) *http.Request {
	target := path
	if domain != "" {
		target += "?domain=" + domain
	}
	r := httptest.NewRequest(method, target, nil)
	if token != "" {
		r.URL.Path = "/paas/caddy/ask/" + token
	}
	r.RemoteAddr = remoteAddr
	return r
}

func doCaddyAsk(t *testing.T, h http.Handler, r *http.Request) (int, caddyAskResponseBody) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var body caddyAskResponseBody
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON response %q: %v", w.Body.String(), err)
	}
	return w.Code, body
}

func TestCaddyAskAllowsVerifiedDomain(t *testing.T) {
	t.Setenv("MW_CADDY_ASK_TOKEN", "valid-caddy-token")
	h := NewCaddyAskHandler(CaddyAskDependencies{
		Lookup: caddyAskLookupFunc(func(_ context.Context, domain string) (string, customdomain.Status, error) {
			if domain != "app.example.com" {
				t.Fatalf("lookup domain = %q", domain)
			}
			return "app.example.com.", customdomain.StatusVerified, nil
		}),
		Subnet: "172.18.0.0/16",
	})

	code, body := doCaddyAsk(t, h, caddyAskRequest(http.MethodGet, "/paas/caddy/ask/valid-caddy-token", "", "APP.example.com.", "172.18.0.20:1234"))
	if code != http.StatusOK || !body.Allowed || body.Domain != "app.example.com" {
		t.Fatalf("verified domain got code=%d body=%+v", code, body)
	}
}

func TestCaddyAskDeniesUnknownDomain(t *testing.T) {
	t.Setenv("MW_CADDY_ASK_TOKEN", "valid-caddy-token")
	h := NewCaddyAskHandler(CaddyAskDependencies{
		Lookup: caddyAskLookupFunc(func(_ context.Context, _ string) (string, customdomain.Status, error) {
			return "", "", errors.New("not found")
		}),
		Subnet: "172.18.0.0/16",
	})

	code, body := doCaddyAsk(t, h, caddyAskRequest(http.MethodGet, "/paas/caddy/ask/valid-caddy-token", "", "unknown.example.com", "172.18.0.20:1234"))
	if code != http.StatusForbidden || body.Allowed || body.Error == "" {
		t.Fatalf("unknown domain got code=%d body=%+v", code, body)
	}
}

func TestCaddyAskDeniesUnverifiedDomain(t *testing.T) {
	t.Setenv("MW_CADDY_ASK_TOKEN", "valid-caddy-token")
	h := NewCaddyAskHandler(CaddyAskDependencies{
		Lookup: caddyAskLookupFunc(func(_ context.Context, _ string) (string, customdomain.Status, error) {
			return "app.example.com", customdomain.StatusPending, nil
		}),
		Subnet: "172.18.0.0/16",
	})

	code, body := doCaddyAsk(t, h, caddyAskRequest(http.MethodGet, "/paas/caddy/ask/valid-caddy-token", "", "app.example.com", "172.18.0.20:1234"))
	if code != http.StatusForbidden || body.Allowed {
		t.Fatalf("unverified domain got code=%d body=%+v", code, body)
	}
}

func TestCaddyAskRejectsBadTokenAndMissingDomain(t *testing.T) {
	t.Setenv("MW_CADDY_ASK_TOKEN", "valid-caddy-token")
	lookupCalled := false
	h := NewCaddyAskHandler(CaddyAskDependencies{
		Lookup: caddyAskLookupFunc(func(_ context.Context, _ string) (string, customdomain.Status, error) {
			lookupCalled = true
			return "app.example.com", customdomain.StatusVerified, nil
		}),
		Subnet: "172.18.0.0/16",
	})

	code, body := doCaddyAsk(t, h, caddyAskRequest(http.MethodGet, "/paas/caddy/ask/bad-token", "", "app.example.com", "172.18.0.20:1234"))
	if code != http.StatusForbidden || body.Allowed || body.Error != "invalid token" {
		t.Fatalf("bad token got code=%d body=%+v", code, body)
	}

	code, body = doCaddyAsk(t, h, caddyAskRequest(http.MethodGet, "/paas/caddy/ask/valid-caddy-token", "", "", "172.18.0.20:1234"))
	if code != http.StatusBadRequest || body.Allowed || body.Error != "invalid domain" {
		t.Fatalf("missing domain got code=%d body=%+v", code, body)
	}
	if lookupCalled {
		t.Fatal("database lookup called before token/subnet/domain validation")
	}
}

func TestCaddyAskRejectsWrongSubnet(t *testing.T) {
	t.Setenv("MW_CADDY_ASK_TOKEN", "valid-caddy-token")
	h := NewCaddyAskHandler(CaddyAskDependencies{
		Lookup: caddyAskLookupFunc(func(_ context.Context, _ string) (string, customdomain.Status, error) {
			t.Fatal("lookup called for out-of-subnet request")
			return "", "", nil
		}),
		Subnet: "172.18.0.0/16",
	})

	code, body := doCaddyAsk(t, h, caddyAskRequest(http.MethodGet, "/paas/caddy/ask/valid-caddy-token", "", "app.example.com", "10.0.0.9:1234"))
	if code != http.StatusForbidden || body.Allowed || body.Error != "source not in control subnet" {
		t.Fatalf("wrong subnet got code=%d body=%+v", code, body)
	}
}

func TestCaddyAskFailsClosedWithoutTokenOrLookup(t *testing.T) {
	t.Setenv("MW_CADDY_ASK_TOKEN", "")
	h := NewCaddyAskHandler(CaddyAskDependencies{
		Lookup: caddyAskLookupFunc(func(_ context.Context, _ string) (string, customdomain.Status, error) {
			t.Fatal("lookup called without configured token")
			return "", "", nil
		}),
		Subnet: "172.18.0.0/16",
	})
	code, body := doCaddyAsk(t, h, caddyAskRequest(http.MethodGet, "/paas/caddy/ask/any", "", "app.example.com", "172.18.0.20:1234"))
	if code != http.StatusForbidden || body.Allowed {
		t.Fatalf("missing configured token got code=%d body=%+v", code, body)
	}

	t.Setenv("MW_CADDY_ASK_TOKEN", "valid-caddy-token")
	h = NewCaddyAskHandler(CaddyAskDependencies{Subnet: "172.18.0.0/16"})
	code, body = doCaddyAsk(t, h, caddyAskRequest(http.MethodGet, "/paas/caddy/ask/valid-caddy-token", "", "app.example.com", "172.18.0.20:1234"))
	if code != http.StatusForbidden || body.Allowed {
		t.Fatalf("nil lookup got code=%d body=%+v", code, body)
	}
}

// TestCaddyAskRestartReconcile proves that the ask decision follows the Ent/DB
// state across a simulated process restart: a domain allowed before restart is
// denied after verification is withdrawn in persistent storage.
func TestCaddyAskRestartReconcile(t *testing.T) {
	t.Setenv("MW_CADDY_ASK_TOKEN", "valid-caddy-token")
	store := map[string]customdomain.Status{"app.example.com": customdomain.StatusVerified}
	lookup := caddyAskLookupFunc(func(_ context.Context, domain string) (string, customdomain.Status, error) {
		status, ok := store[domain]
		if !ok {
			return "", "", errors.New("domain not found")
		}
		return domain, status, nil
	})

	newHandler := func() http.Handler {
		return NewCaddyAskHandler(CaddyAskDependencies{Lookup: lookup, Subnet: "172.18.0.0/16"})
	}
	ask := func(h http.Handler) int {
		code, body := doCaddyAsk(t, h, caddyAskRequest(http.MethodGet, "/paas/caddy/ask/valid-caddy-token", "", "app.example.com", "172.18.0.20:1234"))
		if body.Error != "" && code != http.StatusForbidden {
			t.Fatalf("unexpected error body %q at status %d", body.Error, code)
		}
		return code
	}

	beforeRestart := newHandler()
	if code := ask(beforeRestart); code != http.StatusOK {
		t.Fatalf("domain verified before restart got %d", code)
	}

	// Reconciliation updates persisted verification state; a fresh handler has
	// no in-memory allowlist to bypass the database lookup.
	store["app.example.com"] = customdomain.StatusExpired
	afterRestart := newHandler()
	if code := ask(afterRestart); code != http.StatusForbidden {
		t.Fatalf("domain withdrawn after reconcile/start still allowed: %d", code)
	}
}

func TestCaddyAskNowInjectedIntoLookupContext(t *testing.T) {
	t.Setenv("MW_CADDY_ASK_TOKEN", "valid-caddy-token")
	want := time.Date(2026, 12, 5, 5, 0, 0, 0, time.UTC)
	h := NewCaddyAskHandler(CaddyAskDependencies{
		Lookup: caddyAskLookupFunc(func(ctx context.Context, domain string) (string, customdomain.Status, error) {
			got, ok := ctx.Value(caddyAskNowKey{}).(time.Time)
			if !ok || !got.Equal(want) {
				t.Fatalf("lookup now = %v, ok=%v", got, ok)
			}
			return domain, customdomain.StatusVerified, nil
		}),
		Subnet: "172.18.0.0/16",
		Now:    func() time.Time { return want },
	})

	code, _ := doCaddyAsk(t, h, caddyAskRequest(http.MethodGet, "/paas/caddy/ask/valid-caddy-token", "", "app.example.com", "172.18.0.20:1234"))
	if code != http.StatusOK {
		t.Fatalf("clock-aware lookup got %d", code)
	}
}
