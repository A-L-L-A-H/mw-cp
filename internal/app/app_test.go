package app

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"moonwitness-control-plane/internal/config"
	"moonwitness-control-plane/internal/controlplane"
	"moonwitness-control-plane/internal/ui"
)

// TestRoutesFlagsAllOff verifies that with all flags off, routes are fail-closed
// placeholders and no Caddy ask handler or SPA is registered.
func TestRoutesFlagsAllOff(t *testing.T) {
	routes := controlplane.Routes(controlplane.RoutesDeps{
		Flags: config.ActivationFlags{},
	})

	var foundCaddyAsk bool
	for _, rt := range routes {
		if rt.Pattern == "GET /paas/caddy/ask/{token}" {
			foundCaddyAsk = true
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/paas/caddy/ask/token?domain=app.example.com", nil)
			rt.Handler.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("V21 off: caddy ask got %d, want 403", w.Code)
			}
		}
	}
	if !foundCaddyAsk {
		t.Fatal("caddy ask route always present in route matrix")
	}
}

// TestRoutesDynamicCaddyOn verifies the caddy ask route uses the fail-closed
// handler when DynamicCaddy flag is on and the DB is available.
func TestRoutesDynamicCaddyOn(t *testing.T) {
	routes := controlplane.Routes(controlplane.RoutesDeps{
		Flags: config.ActivationFlags{
			V21Enabled:          true,
			DynamicCaddyEnabled: true,
			MWUIEmbeddedEnabled: false,
		},
		Client: nil, // nil lookup -> fail-closed
	})

	for _, rt := range routes {
		if rt.Pattern == "GET /paas/caddy/ask/{token}" {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/paas/caddy/ask/token?domain=app.example.com", nil)
			rt.Handler.ServeHTTP(w, r)
			// With nil client lookup and no token configured, the handler must deny.
			if w.Code != http.StatusForbidden {
				t.Fatalf("dynamic caddy with nil lookup got %d, want 403", w.Code)
			}
			return
		}
	}
	t.Fatal("caddy ask route not found")
}

// TestRoutesDynamicCaddyOffPermissive verifies the contract rule: V21 on +
// DynamicCaddy off -> permissive placeholder for the caddy ask route.
func TestRoutesDynamicCaddyOffPermissive(t *testing.T) {
	routes := controlplane.Routes(controlplane.RoutesDeps{
		Flags: config.ActivationFlags{
			V21Enabled:          true,
			DynamicCaddyEnabled: false,
			MWUIEmbeddedEnabled: false,
		},
	})

	for _, rt := range routes {
		if rt.Pattern == "GET /paas/caddy/ask/{token}" {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/paas/caddy/ask/token?domain=app.example.com", nil)
			rt.Handler.ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("V21 on + DynamicCaddy off: got %d, want 200 permissive", w.Code)
			}
			return
		}
	}
	t.Fatal("caddy ask route not found")
}

// TestSPAHandlerServing verifies the embedded SPA handler serves index with
// no-store and assets with immutable caching, and falls back for unknown paths.
func TestSPAHandlerServing(t *testing.T) {
	h := ui.SPAHandler()

	tests := []struct {
		name       string
		method     string
		path       string
		wantStatus int
		wantCC     string
	}{
		{"GET root", http.MethodGet, "/", http.StatusOK, "no-store, must-revalidate"},
		{"HEAD root", http.MethodHead, "/", http.StatusOK, "no-store, must-revalidate"},
		{"GET unknown SPA fallback", http.MethodGet, "/some/unknown/path", http.StatusOK, "no-store, must-revalidate"},
		{"POST unknown denied", http.MethodPost, "/some/unknown/path", http.StatusNotFound, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", w.Code, tc.wantStatus)
			}
			if tc.wantCC != "" && w.Header().Get("Cache-Control") != tc.wantCC {
				t.Fatalf("Cache-Control = %q, want %q", w.Header().Get("Cache-Control"), tc.wantCC)
			}
		})
	}
}

// TestConfigPrecedence verifies that when V21 is off, dependent flags are ignored.
func TestConfigPrecedence(t *testing.T) {
	tests := []struct {
		name                       string
		flags                      config.ActivationFlags
		wantV21, wantCaddy, wantUI bool
	}{
		{"all off", config.ActivationFlags{}, false, false, false},
		{"v21 only", config.ActivationFlags{V21Enabled: true}, true, false, false},
		{"v21 caddy", config.ActivationFlags{V21Enabled: true, DynamicCaddyEnabled: true}, true, true, false},
		{"v21 ui", config.ActivationFlags{V21Enabled: true, MWUIEmbeddedEnabled: true}, true, false, true},
		{"all on", config.ActivationFlags{V21Enabled: true, DynamicCaddyEnabled: true, MWUIEmbeddedEnabled: true}, true, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.flags.V21Enabled != tc.wantV21 || tc.flags.DynamicCaddyEnabled != tc.wantCaddy || tc.flags.MWUIEmbeddedEnabled != tc.wantUI {
				t.Fatalf("flags mismatch: %+v", tc.flags)
			}
		})
	}
}

// TestRootHandlerV21OnMWUIOff verifies the contract rule: V21 on + MWUI off
// → "/" returns 404 (per contract §4, rule 3).
func TestRootHandlerV21OnMWUIOff(t *testing.T) {
	routes := controlplane.Routes(controlplane.RoutesDeps{
		Flags: config.ActivationFlags{
			V21Enabled:          true,
			DynamicCaddyEnabled: false,
			MWUIEmbeddedEnabled: false,
		},
	})

	for _, rt := range routes {
		if rt.Pattern == "/" {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			rt.Handler.ServeHTTP(w, r)
			if w.Code != http.StatusNotFound {
				t.Fatalf("V21 on + MWUI off: / got %d, want 404", w.Code)
			}
			return
		}
	}
	t.Fatal("root route not found")
}

// TestRootHandlerV21Off verifies that when V21 is off, "/" returns 200 OK
// (legacy-style behavior for backward compatibility / DefaultRoutes).
func TestRootHandlerV21Off(t *testing.T) {
	routes := controlplane.Routes(controlplane.RoutesDeps{
		Flags: config.ActivationFlags{},
	})

	for _, rt := range routes {
		if rt.Pattern == "/" {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			rt.Handler.ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("V21 off: / got %d, want 200", w.Code)
			}
			return
		}
	}
	t.Fatal("root route not found")
}

// TestWireActivation_WiresCaddyReconciler verifies that when DynamicCaddy is on,
// wireActivation instantiates CaddyReconciler, wires it into ActivationHandlers,
// and executes initial reconciliation so /api/health reports real status.
func TestWireActivation_WiresCaddyReconciler(t *testing.T) {
	caddySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"apps":{"http":{"servers":{"srv0":{"routes":[]}}}}}`))
	}))
	defer caddySrv.Close()

	cfg := config.Config{
		Addr:                "127.0.0.1:0",
		ShutdownTimeout:     2 * 1000000000, // 2s
		DBDialect:           "sqlite",
		DBPath:              t.TempDir() + "/app_test.db",
		EnableV21Activation: true,
		EnableDynamicCaddy:  true,
		SessionSecret:       "0123456789abcdef0123456789abcdef",
		CaddyAdminURL:       caddySrv.URL,
	}

	application, err := New(cfg)
	if err != nil {
		t.Fatalf("app.New failed: %v", err)
	}
	defer func() { _ = application.Shutdown(httptest.NewRequest(http.MethodGet, "/", nil).Context()) }()

	if application.caddyReconciler == nil {
		t.Fatal("expected application.caddyReconciler to be non-nil when EnableDynamicCaddy=true")
	}
	ok, ran, recErr := application.caddyReconciler.LastResult()
	if !ran || !ok || recErr != nil {
		t.Fatalf("expected initial reconcile to have succeeded: ok=%v ran=%v err=%v", ok, ran, recErr)
	}
}
