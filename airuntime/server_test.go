package airuntime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newTestServer builds a Server whose gateway has no Bifrost client. Every test
// here exercises a path that must refuse before reaching a provider, so no
// network client is needed and the tests stay hermetic.
func newTestServer(t *testing.T, catalogJSON string) *Server {
	t.Helper()
	catalog, err := ParseCatalog([]byte(catalogJSON))
	if err != nil {
		t.Fatalf("ParseCatalog: %v", err)
	}
	server, err := NewServer(&Gateway{catalog: catalog, usage: newUsageStore()}, "test-token", nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return server
}

func TestNewServerRequiresToken(t *testing.T) {
	catalog, err := ParseCatalog([]byte(validCatalogJSON))
	if err != nil {
		t.Fatalf("ParseCatalog: %v", err)
	}
	if _, err := NewServer(&Gateway{catalog: catalog}, "  ", nil); err == nil {
		t.Fatal("an empty runtime token must be refused")
	}
	if _, err := NewServer(nil, "token", nil); err == nil {
		t.Fatal("a nil gateway must be refused")
	}
}

func TestUnauthorizedRequestIsRejected(t *testing.T) {
	server := newTestServer(t, validCatalogJSON)

	for name, token := range map[string]string{
		"missing": "",
		"wrong":   "not-the-token",
	} {
		req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d, want 401", name, rec.Code)
		}
	}
}

func TestLivenessNeedsNoToken(t *testing.T) {
	server := newTestServer(t, validCatalogJSON)
	req := httptest.NewRequest(http.MethodGet, "/health/liveliness", nil)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

func TestUsageRequiresTokenAndReportsSummary(t *testing.T) {
	server := newTestServer(t, validCatalogJSON)
	server.gateway.usage.recordRequest(false)
	server.gateway.usage.recordAttempt(usageRecord{promptTokens: 5, completionTokens: 2, costKnown: true, spendUSD: 0.01})

	unauth := httptest.NewRecorder()
	server.Handler().ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/v1/usage", nil))
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", unauth.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/usage?hours=12", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var payload usageSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !payload.Available || payload.WindowHours != 12 || payload.Requests != 1 {
		t.Fatalf("unexpected summary: %+v", payload)
	}
	if payload.PromptTokens != 5 || payload.CompletionTokens != 2 || payload.SpendUSD != 0.01 {
		t.Fatalf("unexpected accounting: %+v", payload)
	}
}

func TestUsageRejectsPost(t *testing.T) {
	server := newTestServer(t, validCatalogJSON)
	req := httptest.NewRequest(http.MethodPost, "/v1/usage", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
}

func TestModelsListsPublicAliasesOnly(t *testing.T) {
	server := newTestServer(t, validCatalogJSON)

	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	var payload struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	ids := map[string]bool{}
	for _, model := range payload.Data {
		ids[model.ID] = true
	}
	for _, alias := range RequiredAliases {
		if !ids[alias] {
			t.Fatalf("alias %q missing from /v1/models", alias)
		}
	}
	// An upstream model name must not leak: clients address aliases, and CP
	// owns which provider serves them.
	if ids["gpt-4o-mini"] {
		t.Fatal("upstream model names must not be listed")
	}
}

func TestChatRejectsUnknownModel(t *testing.T) {
	server := newTestServer(t, validCatalogJSON)

	body := `{"model":"does-not-exist","messages":[{"role":"user","content":"hi"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if payload.Error.Code != "unknown_model" {
		t.Fatalf("code = %q, want unknown_model", payload.Error.Code)
	}
}

// The MW Free guarantee at the HTTP boundary: with no free credential
// configured, mw-free must be refused, never routed to a paid model.
func TestFreeAliasRefusedWithoutFreeCapacity(t *testing.T) {
	t.Setenv("MW_TEST_OPENROUTER_KEY", "")
	catalogJSON := strings.Replace(validCatalogJSON,
		`"openrouter": "OPENROUTER_API_KEY"`,
		`"openrouter": "MW_TEST_OPENROUTER_KEY"`, 1)
	server := newTestServer(t, catalogJSON)

	body := `{"model":"mw-free","messages":[{"role":"user","content":"hi"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if payload.Error.Code != "free_capacity_exhausted" {
		t.Fatalf("code = %q, want free_capacity_exhausted", payload.Error.Code)
	}
}

func TestChatRejectsMissingMessages(t *testing.T) {
	server := newTestServer(t, validCatalogJSON)

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"mw-auto"}`))
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestChatRejectsGet(t *testing.T) {
	server := newTestServer(t, validCatalogJSON)
	req := httptest.NewRequest(http.MethodGet, "/v1/chat/completions", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
}

// A body over the cap must be refused before it is buffered in full.
func TestOversizedBodyIsRefused(t *testing.T) {
	server := newTestServer(t, validCatalogJSON)

	huge := strings.Repeat("a", maxBodyBytes+1024)
	body := `{"model":"mw-auto","messages":[{"role":"user","content":"` + huge + `"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
}

func TestServeRefusesNonLoopbackAddress(t *testing.T) {
	server := newTestServer(t, validCatalogJSON)
	if err := server.Serve(t.Context(), "0.0.0.0:4401"); err == nil {
		t.Fatal("the runtime must refuse to bind a routable address")
	}
	if err := server.Serve(t.Context(), "not-an-address"); err == nil {
		t.Fatal("the runtime must refuse a malformed listen address")
	}
}
