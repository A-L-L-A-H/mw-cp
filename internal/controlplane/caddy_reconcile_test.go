package controlplane

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	"moonwitness-control-plane/ent"
	"moonwitness-control-plane/ent/customdomain"
	"moonwitness-control-plane/ent/migrate"
	_ "moonwitness-control-plane/ent/runtime" // registers schema defaults (UUID IDs)
	"moonwitness-control-plane/internal/auth"
	"moonwitness-control-plane/internal/db"

	_ "modernc.org/sqlite"

	entsql "entgo.io/ent/dialect/sql"
)

// systemCtx returns a context with a system viewer so Ent privacy policies
// allow direct fixture writes in tests.
func systemCtx(ctx context.Context) context.Context {
	return auth.WithViewer(ctx, auth.Viewer{IsSystem: true, Subject: "system"})
}

// seedTestApp creates a tenant and app for Caddy fixtures. It fails the test
// with the real Ent error rather than allowing a nil dereference later.
func seedTestApp(t *testing.T, client *ent.Client, ctx context.Context, tenantID, appID string) {
	t.Helper()
	if _, err := client.Tenant.Create().SetID(tenantID).SetName("Test Tenant").SetSlug(tenantID).Save(ctx); err != nil {
		// The setup path may already have created the tenant; that is expected.
		if _, getErr := client.Tenant.Get(ctx, tenantID); getErr != nil {
			t.Fatalf("create tenant %s: %v", tenantID, err)
		}
	}
	if _, err := client.App.Create().
		SetID(appID).
		SetTenantID(tenantID).
		SetName("Test App").
		SetSlug("test-app").
		SetImage("nginx:latest").
		SetPort(8080).
		SetStatus("running").
		Save(ctx); err != nil {
		t.Fatalf("create app %s: %v", appID, err)
	}
}

func newTestEntClientForCaddy(t *testing.T) *ent.Client {
	t.Helper()
	ctx := systemCtx(context.Background())
	path := t.TempDir() + "/test.db"
	d, err := db.OpenDatabase(ctx, db.SQLiteDialect, path)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	drv := entsql.OpenDB(dialect.SQLite, d)
	client := ent.NewClient(ent.Driver(drv))
	t.Cleanup(func() { _ = client.Close() })
	if err := client.Schema.Create(ctx, migrate.WithDropIndex(true), migrate.WithDropColumn(true)); err != nil {
		t.Fatalf("schema create: %v", err)
	}
	return client
}

// fakeCaddyAdmin is a stateful stand-in for the Caddy Admin API. It serves the
// last loaded config back on GET /config/ and counts /load calls.
type fakeCaddyAdmin struct {
	mu         sync.Mutex
	config     map[string]any
	loadCalls  int
	loadStatus int
}

func newFakeCaddyAdmin() *fakeCaddyAdmin {
	return &fakeCaddyAdmin{
		config: map[string]any{
			"apps": map[string]any{
				"http": map[string]any{
					"servers": map[string]any{
						"srv0": map[string]any{
							"listen": []string{":443"},
							"routes": []any{},
						},
					},
				},
			},
		},
		loadStatus: http.StatusOK,
	}
}

func (f *fakeCaddyAdmin) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.URL.Path {
		case "/config/":
			if r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(f.config)
		case "/load":
			if r.Method != http.MethodPost {
				http.NotFound(w, r)
				return
			}
			f.loadCalls++
			if f.loadStatus != http.StatusOK {
				w.WriteHeader(f.loadStatus)
				return
			}
			var loaded map[string]any
			if err := json.NewDecoder(r.Body).Decode(&loaded); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			f.config = loaded
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		default:
			http.NotFound(w, r)
		}
	})
}

func (f *fakeCaddyAdmin) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loadCalls
}

func TestCaddyReconciler_AddDomain(t *testing.T) {
	client := newTestEntClientForCaddy(t)
	fake := newFakeCaddyAdmin()
	caddyServer := httptest.NewServer(fake.handler())
	defer caddyServer.Close()

	reconciler := NewCaddyReconciler(client, caddyServer.URL)

	ctx := systemCtx(context.Background())
	seedTestApp(t, client, ctx, "tenant-1", "app-1")
	appEnt, err := client.App.Get(ctx, "app-1")
	if err != nil {
		t.Fatalf("get seeded app: %v", err)
	}
	if _, err := client.CustomDomain.Create().
		SetID("domain-1").
		SetTenantID("tenant-1").
		SetAppID(appEnt.ID).
		SetDomain("app.example.com").
		SetStatus(customdomain.StatusVerified).
		SetVerificationMethod(customdomain.VerificationMethodDNS).
		Save(ctx); err != nil {
		t.Fatalf("create domain: %v", err)
	}

	changed, err := reconciler.Reconcile(ctx)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !changed {
		t.Fatal("expected change on first reconcile")
	}
	if fake.calls() != 1 {
		t.Fatalf("load calls = %d want 1", fake.calls())
	}
	if !fakeCaddyHasHost(t, fake, "app.example.com") {
		t.Fatal("expected route for app.example.com after reconcile")
	}
}

func TestCaddyReconciler_RevokeDomain(t *testing.T) {
	client := newTestEntClientForCaddy(t)
	fake := newFakeCaddyAdmin()
	caddyServer := httptest.NewServer(fake.handler())
	defer caddyServer.Close()

	reconciler := NewCaddyReconciler(client, caddyServer.URL)
	ctx := systemCtx(context.Background())

	seedTestApp(t, client, ctx, "tenant-1", "app-1")
	appEnt, err := client.App.Get(ctx, "app-1")
	if err != nil {
		t.Fatalf("get seeded app: %v", err)
	}
	if _, err := client.CustomDomain.Create().
		SetID("domain-1").
		SetTenantID("tenant-1").
		SetAppID(appEnt.ID).
		SetDomain("app.example.com").
		SetStatus(customdomain.StatusVerified).
		SetVerificationMethod(customdomain.VerificationMethodDNS).
		Save(ctx); err != nil {
		t.Fatalf("create domain: %v", err)
	}

	changed, err := reconciler.Reconcile(ctx)
	if err != nil {
		t.Fatalf("reconcile 1: %v", err)
	}
	if !changed {
		t.Fatal("expected change on first reconcile")
	}

	if _, err := client.CustomDomain.UpdateOneID("domain-1").
		SetStatus(customdomain.StatusFailed).
		Save(ctx); err != nil {
		t.Fatalf("revoke domain: %v", err)
	}

	changed, err = reconciler.Reconcile(ctx)
	if err != nil {
		t.Fatalf("reconcile 2: %v", err)
	}
	if !changed {
		t.Fatal("expected change on revoke")
	}
	if fakeCaddyHasHost(t, fake, "app.example.com") {
		t.Fatal("expected route removal after revoke")
	}
}

func TestCaddyReconciler_RestartNoDiff(t *testing.T) {
	client := newTestEntClientForCaddy(t)
	fake := newFakeCaddyAdmin()
	caddyServer := httptest.NewServer(fake.handler())
	defer caddyServer.Close()

	ctx := systemCtx(context.Background())
	seedTestApp(t, client, ctx, "tenant-1", "app-1")
	appEnt, err := client.App.Get(ctx, "app-1")
	if err != nil {
		t.Fatalf("get seeded app: %v", err)
	}
	if _, err := client.CustomDomain.Create().
		SetID("domain-1").
		SetTenantID("tenant-1").
		SetAppID(appEnt.ID).
		SetDomain("app.example.com").
		SetStatus(customdomain.StatusVerified).
		SetVerificationMethod(customdomain.VerificationMethodDNS).
		Save(ctx); err != nil {
		t.Fatalf("create domain: %v", err)
	}

	// First reconciler instance applies the route.
	reconciler1 := NewCaddyReconciler(client, caddyServer.URL)
	changed, err := reconciler1.Reconcile(ctx)
	if err != nil {
		t.Fatalf("reconcile 1: %v", err)
	}
	if !changed {
		t.Fatal("expected first reconcile to apply the route")
	}
	loadsAfterFirst := fake.calls()

	// Simulate restart - new reconciler instance sees the same live config.
	reconciler2 := NewCaddyReconciler(client, caddyServer.URL)
	changed, err = reconciler2.Reconcile(ctx)
	if err != nil {
		t.Fatalf("reconcile 2: %v", err)
	}
	if changed {
		t.Fatal("expected no change after restart when config matches")
	}
	if fake.calls() != loadsAfterFirst {
		t.Fatalf("restart triggered a load: calls = %d want %d", fake.calls(), loadsAfterFirst)
	}
}

func TestCaddyReconciler_NoChangeNoPost(t *testing.T) {
	client := newTestEntClientForCaddy(t)
	fake := newFakeCaddyAdmin()
	caddyServer := httptest.NewServer(fake.handler())
	defer caddyServer.Close()

	ctx := systemCtx(context.Background())
	seedTestApp(t, client, ctx, "tenant-1", "app-1")
	appEnt, err := client.App.Get(ctx, "app-1")
	if err != nil {
		t.Fatalf("get seeded app: %v", err)
	}
	if _, err := client.CustomDomain.Create().
		SetID("domain-1").
		SetTenantID("tenant-1").
		SetAppID(appEnt.ID).
		SetDomain("app.example.com").
		SetStatus(customdomain.StatusVerified).
		SetVerificationMethod(customdomain.VerificationMethodDNS).
		Save(ctx); err != nil {
		t.Fatalf("create domain: %v", err)
	}

	reconciler := NewCaddyReconciler(client, caddyServer.URL)
	changed, err := reconciler.Reconcile(ctx)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !changed {
		t.Fatal("expected first reconcile to apply the route")
	}
	loadsAfterFirst := fake.calls()

	changed, err = reconciler.Reconcile(ctx)
	if err != nil {
		t.Fatalf("reconcile 2: %v", err)
	}
	if changed {
		t.Fatal("expected no change on second reconcile")
	}
	if fake.calls() != loadsAfterFirst {
		t.Fatalf("unexpected /load call: calls = %d want %d", fake.calls(), loadsAfterFirst)
	}
}

func TestCaddyReconciler_CaddyUnreachable(t *testing.T) {
	client := newTestEntClientForCaddy(t)

	// Point at a closed loopback port: no DNS, no external network dependency.
	reconciler := NewCaddyReconciler(client, "http://127.0.0.1:1")
	reconciler.httpClient = &http.Client{Timeout: 100 * time.Millisecond}

	ctx := systemCtx(context.Background())
	seedTestApp(t, client, ctx, "tenant-1", "app-1")
	appEnt, err := client.App.Get(ctx, "app-1")
	if err != nil {
		t.Fatalf("get seeded app: %v", err)
	}
	if _, err := client.CustomDomain.Create().
		SetID("domain-1").
		SetTenantID("tenant-1").
		SetAppID(appEnt.ID).
		SetDomain("app.example.com").
		SetStatus(customdomain.StatusVerified).
		SetVerificationMethod(customdomain.VerificationMethodDNS).
		Save(ctx); err != nil {
		t.Fatalf("create domain: %v", err)
	}

	if _, err := reconciler.Reconcile(ctx); err == nil {
		t.Fatal("expected error when Caddy unreachable")
	}
}

func TestCaddyReconciler_CaddyReturns500(t *testing.T) {
	client := newTestEntClientForCaddy(t)
	fake := newFakeCaddyAdmin()
	fake.loadStatus = http.StatusInternalServerError
	caddyServer := httptest.NewServer(fake.handler())
	defer caddyServer.Close()

	reconciler := NewCaddyReconciler(client, caddyServer.URL)
	ctx := systemCtx(context.Background())

	seedTestApp(t, client, ctx, "tenant-1", "app-1")
	appEnt, err := client.App.Get(ctx, "app-1")
	if err != nil {
		t.Fatalf("get seeded app: %v", err)
	}
	if _, err := client.CustomDomain.Create().
		SetID("domain-1").
		SetTenantID("tenant-1").
		SetAppID(appEnt.ID).
		SetDomain("app.example.com").
		SetStatus(customdomain.StatusVerified).
		SetVerificationMethod(customdomain.VerificationMethodDNS).
		Save(ctx); err != nil {
		t.Fatalf("create domain: %v", err)
	}

	if _, err := reconciler.Reconcile(ctx); err == nil {
		t.Fatal("expected error when Caddy returns 500")
	}
}

// fakeCaddyHasHost reports whether the loaded config contains a route matcher
// for the given host.
func fakeCaddyHasHost(t *testing.T, fake *fakeCaddyAdmin, host string) bool {
	t.Helper()
	fake.mu.Lock()
	defer fake.mu.Unlock()
	apps, _ := fake.config["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	srv0, _ := servers["srv0"].(map[string]any)
	routes, _ := srv0["routes"].([]any)
	for _, raw := range routes {
		route, _ := raw.(map[string]any)
		matchers, _ := route["match"].([]any)
		for _, m := range matchers {
			mm, _ := m.(map[string]any)
			hosts, _ := mm["host"].([]any)
			for _, h := range hosts {
				if hs, _ := h.(string); hs == host {
					return true
				}
			}
		}
	}
	return false
}
