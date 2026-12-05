package controlplane

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	_ "modernc.org/sqlite"

	"moonwitness-control-plane/ent"
	"moonwitness-control-plane/ent/customdomain"
	"moonwitness-control-plane/ent/migrate"
	_ "moonwitness-control-plane/ent/runtime" // registers schema defaults (UUID IDs)
	"moonwitness-control-plane/internal/auth"
	"moonwitness-control-plane/internal/config"
	"moonwitness-control-plane/internal/db"

	entsql "entgo.io/ent/dialect/sql"
)

// testAuthenticator wraps a SessionManager to implement Authenticator for tests
type testAuthenticator struct {
	sessions *auth.SessionManager
}

func (t *testAuthenticator) VerifyRIDToken(ctx context.Context, rawToken string) (auth.Viewer, error) {
	return auth.Viewer{}, auth.ErrUnauthenticated
}

func (t *testAuthenticator) VerifySession(ctx context.Context, cookieValue string) (auth.Viewer, error) {
	if t.sessions == nil {
		return auth.Viewer{}, auth.ErrUnauthenticated
	}
	return t.sessions.Verify(ctx, cookieValue)
}

func (t *testAuthenticator) VerifyCaddyAskToken(token string) bool {
	return false
}

// newTestRouter builds the full v2.1 mux with activation routes overriding
// base placeholders and middleware applied (so web_session routes get a Viewer).
func newTestRouter(t *testing.T, h *ActivationHandlers, authn auth.Authenticator) http.Handler {
	t.Helper()
	base := Routes(RoutesDeps{
		Client:        h.Client,
		Authenticator: authn,
		SetupService:  h.Setup,
		Flags: config.ActivationFlags{
			V21Enabled:          h.Flags.V21Enabled,
			DynamicCaddyEnabled: h.Flags.DynamicCaddyEnabled,
			MWUIEmbeddedEnabled: h.Flags.MWUIEmbeddedEnabled,
		},
	})
	activation := BuildActivationRoutes(ActivationDeps{
		Client:        h.Client,
		DB:            h.DB,
		Authenticator: authn,
		Sessions:      h.Sessions,
		Setup:         h.Setup,
		Flags:         h.Flags,
		Version:       h.Version,
		BuildDate:     h.BuildDate,
		StartedAt:     h.StartedAt,
		CaddyAdminURL: "",
	})
	// Activation routes win on pattern conflicts.
	merged := make([]Route, 0, len(base)+len(activation))
	seen := make(map[string]bool, len(base)+len(activation))
	for _, rt := range activation {
		merged = append(merged, rt)
		seen[rt.Pattern] = true
	}
	for _, rt := range base {
		if !seen[rt.Pattern] {
			merged = append(merged, rt)
			seen[rt.Pattern] = true
		}
	}
	return buildMux(authn, merged)
}

// entDialectForDB maps the project's "sqlite" dialect to entgo's "sqlite3".
func entDialectForDB(d string) string {
	if d == db.PostgresDialect {
		return dialect.Postgres
	}
	return dialect.SQLite
}

func newTestEntClient(t *testing.T) *ent.Client {
	t.Helper()
	ctx := systemCtx(context.Background())
	path := t.TempDir() + "/test.db"
	d, err := db.OpenDatabase(ctx, db.SQLiteDialect, path)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	drv := entsql.OpenDB(entDialectForDB(db.SQLiteDialect), d)
	client := ent.NewClient(ent.Driver(drv))
	t.Cleanup(func() { _ = client.Close() })
	if err := client.Schema.Create(ctx, migrate.WithDropIndex(true), migrate.WithDropColumn(true)); err != nil {
		t.Fatalf("schema create: %v", err)
	}
	return client
}

func newTestSetupService(t *testing.T, db *sql.DB) auth.SetupService {
	t.Helper()
	svc, err := auth.NewSQLSetupService(db)
	if err != nil {
		t.Fatalf("new setup service: %v", err)
	}
	return svc
}

func newTestHandlers(t *testing.T) (*ActivationHandlers, *ent.Client, *sql.DB, *testAuthenticator) {
	t.Helper()
	ctx := systemCtx(context.Background())
	path := t.TempDir() + "/test.db"
	d, err := db.OpenDatabase(ctx, db.SQLiteDialect, path)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	drv := entsql.OpenDB(entDialectForDB(db.SQLiteDialect), d)
	client := ent.NewClient(ent.Driver(drv))
	t.Cleanup(func() { _ = client.Close() })
	if err := client.Schema.Create(ctx, migrate.WithDropIndex(true), migrate.WithDropColumn(true)); err != nil {
		t.Fatalf("schema create: %v", err)
	}

	sessions := auth.NewSessionManager([]byte("test-session-secret-32-bytes-min"))
	setupSvc, err := auth.NewSQLSetupService(d)
	if err != nil {
		t.Fatalf("setup service: %v", err)
	}

	h := &ActivationHandlers{
		Client:    client,
		DB:        d,
		Sessions:  sessions,
		Setup:     setupSvc,
		Flags:     ActivationFlags{V21Enabled: true, DynamicCaddyEnabled: true, MWUIEmbeddedEnabled: true},
		Version:   "v2.1.0-test",
		BuildDate: time.Now().UTC().Format(time.RFC3339),
		StartedAt: time.Now().UTC(),
	}
	// Create a test authenticator that wraps the session manager
	authenticator := &testAuthenticator{sessions: sessions}
	return h, client, d, authenticator
}

func doRequest(t *testing.T, h http.Handler, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestAuthStatus(t *testing.T) {
	h, _, _, authn := newTestHandlers(t)
	router := newTestRouter(t, h, authn)

	w := doRequest(t, router, "GET", "/api/auth/status", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d want %d", w.Code, http.StatusOK)
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !resp["setupRequired"].(bool) {
		t.Fatalf("setupRequired should be true initially")
	}
	if resp["version"] != "v2.1.0-test" {
		t.Fatalf("version mismatch: %v", resp["version"])
	}
}

func TestAuthSetup(t *testing.T) {
	h, _, _, authn := newTestHandlers(t)
	router := newTestRouter(t, h, authn)

	// First, generate a setup token
	ctx := systemCtx(context.Background())
	token, expires, err := h.Setup.GenerateToken(ctx)
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	_ = expires

	// Test setup with valid token
	body := `{"token":"` + token + `","name":"Test Owner","email":"owner@example.com"}`
	w := doRequest(t, router, "POST", "/api/auth/setup", body, map[string]string{
		"X-MW-Setup-Token": "dummy", // Not actually checked in this test path
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("setup: got %d want %d, body=%s", w.Code, http.StatusCreated, w.Body.String())
	}
	var resp SetupResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Viewer.Role != "owner" {
		t.Fatalf("role: %v", resp.Viewer.Role)
	}
	if resp.Viewer.AuthClass != auth.AccessSetup {
		t.Fatalf("authClass: %v", resp.Viewer.AuthClass)
	}
	// Check cookies
	cookies := w.Result().Cookies()
	hasSession := false
	hasCSRF := false
	for _, c := range cookies {
		if c.Name == auth.SessionCookieName {
			hasSession = true
		}
		if c.Name == auth.CSRFCookieName {
			hasCSRF = true
		}
	}
	if !hasSession {
		t.Fatal("session cookie not set")
	}
	if !hasCSRF {
		t.Fatal("csrf cookie not set")
	}

	// Test setup again - should fail (already completed)
	w2 := doRequest(t, router, "POST", "/api/auth/setup", body, nil)
	if w2.Code != http.StatusForbidden {
		t.Fatalf("second setup: got %d want %d", w2.Code, http.StatusForbidden)
	}

	// Test invalid token
	w3 := doRequest(t, router, "POST", "/api/auth/setup", `{"token":"invalid","name":"X","email":"x@y.com"}`, nil)
	// After first setup, owner exists so any setup attempt returns SETUP_CLOSED (403)
	if w3.Code != http.StatusForbidden {
		t.Fatalf("invalid token after setup: got %d want %d", w3.Code, http.StatusForbidden)
	}
}

func TestAuthLogin(t *testing.T) {
	h, _, _, authn := newTestHandlers(t)
	router := newTestRouter(t, h, authn)

	// Login should return SETUP_REQUIRED as we don't have credentials stored
	w := doRequest(t, router, "POST", "/api/auth/login", `{"email":"a@b.com","password":"password123"}`, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("login: got %d want %d", w.Code, http.StatusBadRequest)
	}
	var resp ErrorResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Code != "SETUP_REQUIRED" {
		t.Fatalf("code: %v", resp.Code)
	}
}

func TestAuthLogout(t *testing.T) {
	h, _, _, authn := newTestHandlers(t)
	router := newTestRouter(t, h, authn)

	// First do setup to get cookies
	ctx := systemCtx(context.Background())
	token, _, _ := h.Setup.GenerateToken(ctx)
	body := `{"token":"` + token + `","name":"Test","email":"test@example.com"}`
	w1 := doRequest(t, router, "POST", "/api/auth/setup", body, nil)
	if w1.Code != http.StatusCreated {
		t.Fatalf("setup failed: %d", w1.Code)
	}

	// Extract cookies
	var sessionCookie, csrfCookie *http.Cookie
	for _, c := range w1.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessionCookie = c
		}
		if c.Name == auth.CSRFCookieName {
			csrfCookie = c
		}
	}

	// Now logout with cookies and CSRF
	w2 := doRequest(t, router, "POST", "/api/auth/logout", "", map[string]string{
		"Cookie":       sessionCookie.String(),
		"X-CSRF-Token": csrfCookie.Value,
	})
	if w2.Code != http.StatusNoContent {
		t.Fatalf("logout: got %d want %d", w2.Code, http.StatusNoContent)
	}

	// Check cookies cleared
	for _, c := range w2.Result().Cookies() {
		if c.Name == auth.SessionCookieName && c.MaxAge != -1 {
			t.Fatal("session cookie not cleared")
		}
		if c.Name == auth.CSRFCookieName && c.MaxAge != -1 {
			t.Fatal("csrf cookie not cleared")
		}
	}
}

func TestStatus(t *testing.T) {
	h, _, _, authn := newTestHandlers(t)
	router := newTestRouter(t, h, authn)

	// Need auth - first setup
	ctx := systemCtx(context.Background())
	token, _, _ := h.Setup.GenerateToken(ctx)
	setupBody := `{"token":"` + token + `","name":"Test","email":"test@example.com"}`
	w1 := doRequest(t, router, "POST", "/api/auth/setup", setupBody, nil)
	if w1.Code != http.StatusCreated {
		t.Fatalf("setup failed: %d", w1.Code)
	}

	var sessionCookie *http.Cookie
	for _, c := range w1.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessionCookie = c
			break
		}
	}

	// Test /api/status
	w := doRequest(t, router, "GET", "/api/status", "", map[string]string{
		"Cookie": sessionCookie.String(),
	})
	if w.Code != http.StatusOK {
		t.Fatalf("status: got %d want %d, body=%s", w.Code, http.StatusOK, w.Body.String())
	}
	var resp StatusResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.App.Version != "v2.1.0-test" {
		t.Fatalf("version: %v", resp.App.Version)
	}
	if !resp.Activation.V21Enabled {
		t.Fatal("V21Enabled should be true")
	}
}

func TestAppsList(t *testing.T) {
	h, client, _, authn := newTestHandlers(t)
	router := newTestRouter(t, h, authn)

	// Setup and auth
	ctx := systemCtx(context.Background())
	token, _, _ := h.Setup.GenerateToken(ctx)
	setupBody := `{"token":"` + token + `","name":"Test","email":"test@example.com"}`
	w1 := doRequest(t, router, "POST", "/api/auth/setup", setupBody, nil)
	if w1.Code != http.StatusCreated {
		t.Fatalf("setup failed: %d", w1.Code)
	}

	var sessionCookie *http.Cookie
	for _, c := range w1.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessionCookie = c
			break
		}
	}

	// Create a tenant and app directly via Ent for listing
	seedTestApp(t, client, ctx, "default", "app-1")

	w := doRequest(t, router, "GET", "/api/apps", "", map[string]string{
		"Cookie": sessionCookie.String(),
	})
	if w.Code != http.StatusOK {
		t.Fatalf("apps list: got %d want %d, body=%s", w.Code, http.StatusOK, w.Body.String())
	}
	var resp AppsListResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Apps) != 1 {
		t.Fatalf("expected 1 app, got %d", len(resp.Apps))
	}
	if resp.Apps[0].Slug != "test-app" {
		t.Fatalf("slug: %v", resp.Apps[0].Slug)
	}
}

func TestAppCreate(t *testing.T) {
	h, _, _, authn := newTestHandlers(t)
	router := newTestRouter(t, h, authn)

	// Setup and auth
	ctx := systemCtx(context.Background())
	token, _, _ := h.Setup.GenerateToken(ctx)
	setupBody := `{"token":"` + token + `","name":"Test","email":"test@example.com"}`
	w1 := doRequest(t, router, "POST", "/api/auth/setup", setupBody, nil)
	if w1.Code != http.StatusCreated {
		t.Fatalf("setup failed: %d", w1.Code)
	}

	var sessionCookie, csrfCookie *http.Cookie
	for _, c := range w1.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessionCookie = c
		}
		if c.Name == auth.CSRFCookieName {
			csrfCookie = c
		}
	}

	// Test create app
	body := `{"name":"My App","slug":"my-app","image":"nginx:latest","port":8080,"minInstances":1}`
	w := doRequest(t, router, "POST", "/api/apps", body, map[string]string{
		"Cookie":       sessionCookie.String(),
		"X-CSRF-Token": csrfCookie.Value,
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create app: got %d want %d, body=%s", w.Code, http.StatusCreated, w.Body.String())
	}
	var resp AppCreateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.App.Slug != "my-app" {
		t.Fatalf("slug: %v", resp.App.Slug)
	}
	if resp.DeploymentID == "" {
		t.Fatal("deploymentId empty")
	}
	if resp.CorrelationID == "" {
		t.Fatal("correlationId empty")
	}

	// Test duplicate slug
	w2 := doRequest(t, router, "POST", "/api/apps", body, map[string]string{
		"Cookie":       sessionCookie.String(),
		"X-CSRF-Token": csrfCookie.Value,
	})
	if w2.Code != http.StatusConflict {
		t.Fatalf("duplicate: got %d want %d", w2.Code, http.StatusConflict)
	}
}

func TestDomainsList(t *testing.T) {
	h, client, _, authn := newTestHandlers(t)
	router := newTestRouter(t, h, authn)

	// Setup and auth
	ctx := systemCtx(context.Background())
	token, _, _ := h.Setup.GenerateToken(ctx)
	setupBody := `{"token":"` + token + `","name":"Test","email":"test@example.com"}`
	w1 := doRequest(t, router, "POST", "/api/auth/setup", setupBody, nil)
	if w1.Code != http.StatusCreated {
		t.Fatalf("setup failed: %d", w1.Code)
	}

	var sessionCookie *http.Cookie
	for _, c := range w1.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessionCookie = c
			break
		}
	}

	// Create app and domain using seedTestApp
	seedTestApp(t, client, ctx, "default", "app-1")
	appEnt, _ := client.App.Get(ctx, "app-1")
	client.CustomDomain.Create().
		SetID("domain-1").
		SetTenantID("default").
		SetAppID(appEnt.ID).
		SetDomain("app.example.com").
		SetStatus(customdomain.StatusVerified).
		SetVerificationMethod(customdomain.VerificationMethodDNS).
		Save(ctx)

	w := doRequest(t, router, "GET", "/api/domains", "", map[string]string{
		"Cookie": sessionCookie.String(),
	})
	if w.Code != http.StatusOK {
		t.Fatalf("domains list: got %d want %d, body=%s", w.Code, http.StatusOK, w.Body.String())
	}
	var resp DomainsListResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Domains) != 1 {
		t.Fatalf("expected 1 domain, got %d", len(resp.Domains))
	}
	if resp.Domains[0].Domain != "app.example.com" {
		t.Fatalf("domain: %v", resp.Domains[0].Domain)
	}
}

func TestHealth(t *testing.T) {
	h, _, _, authn := newTestHandlers(t)
	router := newTestRouter(t, h, authn)

	w := doRequest(t, router, "GET", "/api/health", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("health: got %d want %d", w.Code, http.StatusOK)
	}
	var resp HealthResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Status != "degraded" {
		t.Fatalf("status: %v", resp.Status)
	}
	if resp.Checks["database"] != "ok" {
		t.Fatalf("database check: %v", resp.Checks["database"])
	}
	if resp.Checks["docker"] != "stale" {
		t.Fatalf("docker check: %v", resp.Checks["docker"])
	}
	if resp.Checks["caddyReconcile"] != "stale" {
		t.Fatalf("caddyReconcile check: %v", resp.Checks["caddyReconcile"])
	}
}

func TestRollback(t *testing.T) {
	h, client, _, authn := newTestHandlers(t)
	router := newTestRouter(t, h, authn)

	// Setup and auth
	ctx := systemCtx(context.Background())
	token, _, _ := h.Setup.GenerateToken(ctx)
	setupBody := `{"token":"` + token + `","name":"Test","email":"test@example.com"}`
	w1 := doRequest(t, router, "POST", "/api/auth/setup", setupBody, nil)
	if w1.Code != http.StatusCreated {
		t.Fatalf("setup failed: %d", w1.Code)
	}

	var sessionCookie, csrfCookie *http.Cookie
	for _, c := range w1.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessionCookie = c
		}
		if c.Name == auth.CSRFCookieName {
			csrfCookie = c
		}
	}

	// Create app and two deployments
	seedTestApp(t, client, ctx, "default", "app-1")
	appEnt, _ := client.App.Get(ctx, "app-1")
	// First deployment (older)
	_, _ = client.Deployment.Create().
		SetID("dep-1").
		SetTenantID("default").
		SetAppID(appEnt.ID).
		SetAction("deploy").
		SetImage("nginx:1.0").
		SetStatus("success").
		Save(ctx)
	// Second deployment (newer)
	dep2, _ := client.Deployment.Create().
		SetID("dep-2").
		SetTenantID("default").
		SetAppID(appEnt.ID).
		SetAction("deploy").
		SetImage("nginx:2.0").
		SetStatus("success").
		Save(ctx)
	_ = dep2

	// Test rollback to previous
	body := `{"appId":"` + appEnt.ID + `"}`
	w := doRequest(t, router, "POST", "/api/rollback", body, map[string]string{
		"Cookie":       sessionCookie.String(),
		"X-CSRF-Token": csrfCookie.Value,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("rollback: got %d want %d, body=%s", w.Code, http.StatusOK, w.Body.String())
	}
	var resp RollbackResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.DeploymentID == "" {
		t.Fatal("deploymentId empty")
	}
	if resp.CorrelationID == "" {
		t.Fatal("correlationId empty")
	}
	if resp.App.Status != "rolling_back" {
		t.Fatalf("status: %v", resp.App.Status)
	}
}
