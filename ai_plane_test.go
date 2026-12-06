package legacy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeRuntime records what CP forwards, so the tests can assert on the wire
// contract (runtime token, tenant header, body) without a real provider.
type fakeRuntime struct {
	server     *httptest.Server
	requests   []recordedRequest
	statusCode int
	body       string
	usageBody  string
	stream     []string
}

type recordedRequest struct {
	Path          string
	Authorization string
	Tenant        string
	Body          map[string]any
}

func newFakeRuntime(t *testing.T) *fakeRuntime {
	t.Helper()
	fake := &fakeRuntime{statusCode: http.StatusOK, body: `{"id":"cmpl-1","choices":[]}`}
	fake.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record := recordedRequest{Path: r.URL.Path, Authorization: r.Header.Get("Authorization"), Tenant: r.Header.Get(aiTenantHeader)}
		if r.Body != nil {
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			_ = json.Unmarshal(raw, &record.Body)
		}
		fake.requests = append(fake.requests, record)

		switch {
		case r.URL.Path == "/health/liveliness":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("I'm alive!"))
			return
		case r.URL.Path == "/v1/usage":
			w.Header().Set("Content-Type", "application/json")
			if fake.statusCode >= 400 {
				w.WriteHeader(fake.statusCode)
				_, _ = w.Write([]byte(fake.body))
				return
			}
			if fake.usageBody != "" {
				_, _ = w.Write([]byte(fake.usageBody))
			} else {
				_, _ = w.Write([]byte(`{"available":true,"window_hours":24,"requests":2,"successful":1,"failed":1,"prompt_tokens":30,"completion_tokens":12,"spend_usd":0.004,"cost_known":true,"persistent":false}`))
			}
			return
		}

		if fake.statusCode >= 400 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(fake.statusCode)
			_, _ = w.Write([]byte(fake.body))
			return
		}
		if len(fake.stream) > 0 {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			for _, chunk := range fake.stream {
				_, _ = w.Write([]byte(chunk))
				if flusher != nil {
					flusher.Flush()
				}
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fake.body))
	}))
	t.Cleanup(fake.server.Close)
	return fake
}

func newTestPlane(t *testing.T, upstream string, configBody string) *aiPlane {
	t.Helper()
	path := writeAICatalog(t, configBody)
	return &aiPlane{
		baseURL:      upstream,
		runtimeKey:   "runtime-secret",
		configPath:   path,
		apiClient:    &http.Client{Timeout: 5 * time.Second},
		streamClient: &http.Client{Timeout: 5 * time.Second},
		catalog:      mustLoadCatalog(t, path),
	}
}

func mustLoadCatalog(t *testing.T, path string) *aiCatalog {
	t.Helper()
	catalog, err := loadAICatalog(path)
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	return catalog
}

func postJSON(t *testing.T, handler http.HandlerFunc, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/ai/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func TestHandleChatForwardsWithMasterKeyAndTenant(t *testing.T) {
	t.Setenv("AI_TEST_FREE_KEY", "free-key")
	fake := newFakeRuntime(t)
	plane := newTestPlane(t, fake.server.URL, aiSafeCatalog)

	rec := postJSON(t, plane.HandleChat, `{"model":"mw-auto","messages":[{"role":"user","content":"hi"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if len(fake.requests) != 1 {
		t.Fatalf("upstream calls = %d, want 1", len(fake.requests))
	}
	upstream := fake.requests[0]
	if upstream.Authorization != "Bearer runtime-secret" {
		t.Fatalf("runtime token not forwarded correctly: %q", upstream.Authorization)
	}
	if upstream.Tenant != "platform" {
		t.Fatalf("tenant header = %q", upstream.Tenant)
	}
	if upstream.Body["model"] != "mw-auto" {
		t.Fatalf("model not forwarded: %v", upstream.Body["model"])
	}
	if rec.Header().Get("x-mw-alias") != "mw-auto" {
		t.Fatalf("alias header missing: %v", rec.Header())
	}
	if strings.Contains(rec.Body.String(), "runtime-secret") {
		t.Fatal("runtime token leaked into the response")
	}
}

func TestHandleChatRejectsUnknownAliasBeforeForwarding(t *testing.T) {
	fake := newFakeRuntime(t)
	plane := newTestPlane(t, fake.server.URL, aiSafeCatalog)

	rec := postJSON(t, plane.HandleChat, `{"model":"mw-nope","messages":[]}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if len(fake.requests) != 0 {
		t.Fatal("unknown alias must never reach the upstream engine")
	}
}

func TestHandleChatRejectsUnsafeFreeConfig(t *testing.T) {
	t.Setenv("AI_TEST_FREE_KEY", "free-key")
	fake := newFakeRuntime(t)
	unsafeConfig := strings.Replace(aiSafeCatalog,
		`"model": "free-model",       "free_eligible": true`,
		`"model": "free-model",       "free_eligible": false`, 1)

	plane := &aiPlane{
		baseURL:      fake.server.URL,
		runtimeKey:   "runtime-secret",
		apiClient:    &http.Client{Timeout: 5 * time.Second},
		streamClient: &http.Client{Timeout: 5 * time.Second},
	}
	plane.configPath = writeAICatalog(t, unsafeConfig)
	plane.Reload()

	rec := postJSON(t, plane.HandleChat, `{"model":"mw-free","messages":[]}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "mw_free_unsafe") {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
	if len(fake.requests) != 0 {
		t.Fatal("unsafe free config must not reach the engine")
	}
}

func TestHandleChatFreeAliasWithoutCapacityNeverCallsUpstream(t *testing.T) {
	t.Setenv("AI_TEST_FREE_KEY", "")
	fake := newFakeRuntime(t)
	plane := newTestPlane(t, fake.server.URL, aiSafeCatalog)

	rec := postJSON(t, plane.HandleChat, `{"model":"mw-free","messages":[]}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "free_capacity_exhausted") {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
	if len(fake.requests) != 0 {
		t.Fatal("exhausted free capacity must never fall through to the engine")
	}
}

func TestHandleChatStreamingIsFlushedThrough(t *testing.T) {
	t.Setenv("AI_TEST_FREE_KEY", "free-key")
	fake := newFakeRuntime(t)
	fake.stream = []string{
		"data: {\"choices\":[{\"delta\":{\"content\":\"he\"}}]}\n\n",
		"data: {\"choices\":[{\"delta\":{\"content\":\"llo\"}}]}\n\n",
		"data: [DONE]\n\n",
	}
	plane := newTestPlane(t, fake.server.URL, aiSafeCatalog)

	rec := postJSON(t, plane.HandleChat, `{"model":"mw-free","stream":true,"messages":[]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content type = %q", ct)
	}
	body := rec.Body.String()
	if body != strings.Join(fake.stream, "") {
		t.Fatalf("stream altered:\n got: %q\nwant: %q", body, strings.Join(fake.stream, ""))
	}
	if rec.Header().Get("X-Accel-Buffering") != "no" {
		t.Fatal("streaming response must disable proxy buffering")
	}
}

func TestHandleChatMapsUpstreamErrorsWithoutLeakingSecrets(t *testing.T) {
	t.Setenv("AI_TEST_FREE_KEY", "free-key")
	fake := newFakeRuntime(t)
	fake.statusCode = http.StatusTooManyRequests
	fake.body = `{"error":{"message":"rate limited by provider","code":"rate_limit"}}`
	plane := newTestPlane(t, fake.server.URL, aiSafeCatalog)

	rec := postJSON(t, plane.HandleChat, `{"model":"mw-free","messages":[]}`)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "rate limited by provider") {
		t.Fatalf("upstream message lost: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "runtime-secret") {
		t.Fatal("master key leaked")
	}
}

func TestHandleModelsReportsFreePolicy(t *testing.T) {
	t.Setenv("AI_TEST_FREE_KEY", "free-key")
	fake := newFakeRuntime(t)
	plane := newTestPlane(t, fake.server.URL, aiSafeCatalog)

	req := httptest.NewRequest(http.MethodGet, "/api/ai/models", nil)
	rec := httptest.NewRecorder()
	plane.HandleModels(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var payload struct {
		Aliases []struct {
			Name     string   `json:"name"`
			FreeOnly bool     `json:"free_only"`
			Models   []string `json:"models"`
		} `json:"aliases"`
		FreeCapacity bool `json:"free_capacity"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(payload.Aliases) != 6 {
		t.Fatalf("aliases = %d, want 6", len(payload.Aliases))
	}
	for _, alias := range payload.Aliases {
		if alias.Name != aiFreeAlias {
			continue
		}
		if !alias.FreeOnly {
			t.Fatal("mw-free must be reported as free-only")
		}
		for _, model := range alias.Models {
			if strings.Contains(model, "paid") || strings.Contains(model, "coder") || strings.Contains(model, "reason") {
				t.Fatalf("mw-free exposes paid model %q", model)
			}
		}
	}
	if !payload.FreeCapacity {
		t.Fatal("free capacity should be available with a credential present")
	}
}

// CP forwards the runtime's summary rather than re-aggregating it. The panel
// used to say "unavailable" because CP asked a spend-log endpoint Bifrost
// never had.
func TestHandleUsageForwardsRuntimeSummary(t *testing.T) {
	fake := newFakeRuntime(t)
	plane := newTestPlane(t, fake.server.URL, aiSafeCatalog)

	req := httptest.NewRequest(http.MethodGet, "/api/ai/usage?hours=24", nil)
	rec := httptest.NewRecorder()
	plane.HandleUsage(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var payload struct {
		Available        bool    `json:"available"`
		WindowHours      int     `json:"window_hours"`
		Requests         int     `json:"requests"`
		Successful       int     `json:"successful"`
		Failed           int     `json:"failed"`
		PromptTokens     int     `json:"prompt_tokens"`
		CompletionTokens int     `json:"completion_tokens"`
		SpendUSD         float64 `json:"spend_usd"`
		CostKnown        bool    `json:"cost_known"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !payload.Available || !payload.CostKnown {
		t.Fatalf("expected an available summary with known cost: %+v", payload)
	}
	if payload.Requests != 2 || payload.Successful != 1 || payload.Failed != 1 {
		t.Fatalf("unexpected counts: %+v", payload)
	}
	if payload.PromptTokens != 30 || payload.CompletionTokens != 12 {
		t.Fatalf("unexpected tokens: %+v", payload)
	}
	if payload.SpendUSD != 0.004 || payload.WindowHours != 24 {
		t.Fatalf("unexpected spend/window: %+v", payload)
	}
	if len(fake.requests) == 0 || fake.requests[len(fake.requests)-1].Path != "/v1/usage" {
		t.Fatalf("CP did not call the runtime usage endpoint: %+v", fake.requests)
	}
	if got := fake.requests[len(fake.requests)-1].Authorization; !strings.HasPrefix(got, "Bearer ") {
		t.Fatalf("usage request is not authenticated: %q", got)
	}
}

// An unavailable or broken runtime must never produce a fabricated zero.
func TestHandleUsageReportsUnavailableWhenRuntimeFails(t *testing.T) {
	fake := newFakeRuntime(t)
	fake.statusCode = http.StatusServiceUnavailable
	fake.body = `{"error":{"message":"down"}}`
	plane := newTestPlane(t, fake.server.URL, aiSafeCatalog)

	req := httptest.NewRequest(http.MethodGet, "/api/ai/usage?hours=24", nil)
	rec := httptest.NewRecorder()
	plane.HandleUsage(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var payload struct {
		Available   bool   `json:"available"`
		Reason      string `json:"reason"`
		WindowHours int    `json:"window_hours"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if payload.Available || payload.Reason == "" || payload.WindowHours != 24 {
		t.Fatalf("expected a explained unavailability: %+v", payload)
	}
}

func TestHandleStatusReportsEngineReachability(t *testing.T) {
	fake := newFakeRuntime(t)
	plane := newTestPlane(t, fake.server.URL, aiSafeCatalog)

	req := httptest.NewRequest(http.MethodGet, "/api/ai/status", nil)
	rec := httptest.NewRecorder()
	plane.HandleStatus(rec, req)

	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if payload["engine_reachable"] != true {
		t.Fatalf("engine should be reachable: %+v", payload)
	}
	if payload["configured"] != true {
		t.Fatalf("catalog should be configured: %+v", payload)
	}
}

func TestHandleProvidersNeverExposeCredentialValues(t *testing.T) {
	t.Setenv("AI_TEST_FREE_KEY", "sk-secret-value")
	fake := newFakeRuntime(t)
	plane := newTestPlane(t, fake.server.URL, aiSafeCatalog)

	req := httptest.NewRequest(http.MethodGet, "/api/ai/providers", nil)
	rec := httptest.NewRecorder()
	plane.HandleProviders(rec, req)

	body := rec.Body.String()
	if strings.Contains(body, "sk-secret-value") || strings.Contains(body, "AI_TEST_FREE_KEY") {
		t.Fatalf("provider response leaked credential material: %s", body)
	}
	if !strings.Contains(body, "openrouter") {
		t.Fatalf("providers missing: %s", body)
	}
}
