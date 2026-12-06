package legacy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MW CP is the authorized entry point for AI. It owns the public aliases, the
// MW Free policy, authorization and usage visibility; the MW AI runtime
// (mw-cp ai-runtime, Bifrost inside) owns provider execution. CP never exposes
// the runtime token, the provider credentials or any provider API to a browser.

const (
	aiMaxBodyBytes    = 8 << 20 // 8 MiB: generous for chat, bounded on purpose
	aiUpstreamTimeout = 180 * time.Second
	// The runtime runs as a sibling process on loopback, never on the network.
	aiDefaultRuntimeURL = "http://127.0.0.1:4401"
	aiTenantHeader      = "X-MW-Tenant-Id"
)

// aiPlane is the CP-side AI control and proxy layer.
type aiPlane struct {
	baseURL    string
	runtimeKey string
	configPath string

	streamClient *http.Client
	apiClient    *http.Client

	mu      sync.RWMutex
	catalog *aiCatalog
	loadErr error
}

// newAIPlaneFromEnv builds the AI plane from the deployment environment.
// A missing or unsafe configuration is recorded, not fatal: CP keeps serving
// the rest of the platform and the AI endpoints fail closed with a clear error.
func newAIPlaneFromEnv() *aiPlane {
	baseURL := strings.TrimRight(env("MW_AI_URL", aiDefaultRuntimeURL), "/")
	plane := &aiPlane{
		baseURL:    baseURL,
		runtimeKey: strings.TrimSpace(os.Getenv("MW_AI_RUNTIME_TOKEN")),
		configPath: env("MW_AI_CATALOG", "/etc/mw-ai/catalog.json"),
		apiClient:  &http.Client{Timeout: aiUpstreamTimeout},
		// Streaming must not be bounded by an overall client timeout: the
		// response is as long as the model keeps generating.
		streamClient: &http.Client{Timeout: 0},
	}
	plane.Reload()
	return plane
}

// Reload re-reads and re-validates the AI catalog.
func (p *aiPlane) Reload() {
	catalog, err := loadAICatalog(p.configPath)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.catalog = catalog
	p.loadErr = err
}

func (p *aiPlane) snapshot() (*aiCatalog, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.catalog, p.loadErr
}

// aiUnavailableError explains why AI is not usable, without leaking details.
func (p *aiPlane) aiUnavailableError() error {
	_, err := p.snapshot()
	return err
}

func writeAIError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
			"type":    "mw_cp_ai_error",
		},
	})
}

func writeAIJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// requireAI returns the catalog or writes a fail-closed error response.
func (p *aiPlane) requireAI(w http.ResponseWriter) (*aiCatalog, bool) {
	catalog, err := p.snapshot()
	if err == nil {
		return catalog, true
	}
	var unsafe *aiUnsafeFreeError
	if errors.As(err, &unsafe) {
		// Refusing to serve is the correct outcome: the alternative is a paid
		// model answering a free request.
		writeAIError(w, http.StatusServiceUnavailable, "mw_free_unsafe",
			"AI is disabled: the mw-free alias could reach a non-free model")
		return nil, false
	}
	writeAIError(w, http.StatusServiceUnavailable, "ai_not_configured",
		"AI is not configured on this control plane")
	return nil, false
}

// aiTenantFromRequest resolves the tenant used for usage attribution.
func aiTenantFromRequest(r *http.Request) string {
	if claims, ok := ridTenantClaimsFromContext(r.Context()); ok && strings.TrimSpace(claims.TenantID) != "" {
		return strings.TrimSpace(claims.TenantID)
	}
	// Browser sessions are platform-scoped: the console operator is not a
	// tenant. Tenant attribution requires a verified RID token.
	return "platform"
}

func (p *aiPlane) upstreamRequest(r *http.Request, path string, body []byte) (*http.Request, error) {
	target, err := url.Parse(p.baseURL + path)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.runtimeKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.runtimeKey)
	}
	req.Header.Set(aiTenantHeader, aiTenantFromRequest(r))
	return req, nil
}

func (p *aiPlane) upstreamGet(r *http.Request, path string) (*http.Request, error) {
	target, err := url.Parse(p.baseURL + path)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	if p.runtimeKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.runtimeKey)
	}
	return req, nil
}

// upstreamErrorBody extracts a safe message from a runtime error response.
func upstreamErrorBody(body []byte, status int) (string, string) {
	var payload struct {
		Error struct {
			Message string `json:"message"`
			Code    string `json:"code"`
		} `json:"error"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(body, &payload); err == nil {
		message := strings.TrimSpace(payload.Error.Message)
		if message == "" {
			message = strings.TrimSpace(payload.Detail)
		}
		if message != "" {
			code := strings.TrimSpace(payload.Error.Code)
			if code == "" {
				code = "upstream_error"
			}
			return code, truncate(message, 400)
		}
	}
	return "upstream_error", http.StatusText(status)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// HandleChat proxies an OpenAI-compatible chat completion to the AI runtime.
//
// Policy checks happen here, before the request leaves the control plane:
//   - unknown aliases are rejected (no accidental provider reach-through),
//   - a free-only alias is rejected if any backing deployment is not free,
//   - an exhausted free pool returns a clear error and never a paid fallback.
func (p *aiPlane) HandleChat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	catalog, ok := p.requireAI(w)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, aiMaxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeAIError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body is too large")
		return
	}

	var envelope struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		writeAIError(w, http.StatusBadRequest, "invalid_request", "request body must be JSON")
		return
	}

	resolution, err := catalog.resolve(envelope.Model)
	if err != nil {
		var unsafe *aiUnsafeFreeError
		if errors.As(err, &unsafe) {
			writeAIError(w, http.StatusServiceUnavailable, "mw_free_unsafe", unsafe.Error())
			return
		}
		writeAIError(w, http.StatusNotFound, "unknown_model",
			fmt.Sprintf("unknown model or alias %q", envelope.Model))
		return
	}

	if resolution.FreeOnly {
		// Free requests must have a usable free deployment. Returning a clear
		// error here is what prevents the runtime from ever considering a paid
		// fallback under load.
		if !catalog.freeCapacityAvailable() {
			writeAIError(w, http.StatusServiceUnavailable, "free_capacity_exhausted",
				"No free-eligible model is currently configured with credentials. Paid models are never used for mw-free.")
			return
		}
	}

	upstream, err := p.upstreamRequest(r, "/v1/chat/completions", body)
	if err != nil {
		writeAIError(w, http.StatusInternalServerError, "internal_error", "cannot build upstream request")
		return
	}

	client := p.apiClient
	if envelope.Stream {
		client = p.streamClient
	}
	resp, err := client.Do(upstream)
	if err != nil {
		writeAIError(w, http.StatusBadGateway, "upstream_unreachable", "AI engine is unreachable")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
		code, message := upstreamErrorBody(errBody, resp.StatusCode)
		writeAIError(w, resp.StatusCode, code, message)
		return
	}

	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if resolution.Alias != "" {
		w.Header().Set("x-mw-alias", resolution.Alias)
	}
	w.Header().Set("Cache-Control", "no-store")

	if envelope.Stream {
		w.Header().Set("X-Accel-Buffering", "no")
	}

	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 4096)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			return
		}
	}
}

// HandleEmbeddings proxies an embeddings request.
func (p *aiPlane) HandleEmbeddings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	catalog, ok := p.requireAI(w)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, aiMaxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeAIError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body is too large")
		return
	}
	var envelope struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		writeAIError(w, http.StatusBadRequest, "invalid_request", "request body must be JSON")
		return
	}
	if _, err := catalog.resolve(envelope.Model); err != nil {
		writeAIError(w, http.StatusNotFound, "unknown_model",
			fmt.Sprintf("unknown model or alias %q", envelope.Model))
		return
	}

	upstream, err := p.upstreamRequest(r, "/v1/embeddings", body)
	if err != nil {
		writeAIError(w, http.StatusInternalServerError, "internal_error", "cannot build upstream request")
		return
	}
	resp, err := p.apiClient.Do(upstream)
	if err != nil {
		writeAIError(w, http.StatusBadGateway, "upstream_unreachable", "AI engine is unreachable")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
		code, message := upstreamErrorBody(errBody, resp.StatusCode)
		writeAIError(w, resp.StatusCode, code, message)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// HandleModels lists the configured aliases and their backing models.
func (p *aiPlane) HandleModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}
	catalog, ok := p.requireAI(w)
	if !ok {
		return
	}

	type aliasView struct {
		Name         string   `json:"name"`
		Strategy     string   `json:"strategy"`
		FreeOnly     bool     `json:"free_only"`
		Models       []string `json:"models"`
		Fallbacks    []string `json:"fallbacks"`
		FreeCapacity bool     `json:"free_capacity_available,omitempty"`
	}
	aliases := make([]aliasView, 0, len(catalog.aliases()))
	for _, alias := range catalog.aliases() {
		deployments := catalog.deploymentsFor(alias)
		models := make([]string, 0, len(deployments))
		freeOnly := alias == aiFreeAlias || aiAliasStrategies[alias] == aiStrategyFree
		for _, deployment := range deployments {
			models = append(models, deployment.Model)
		}
		view := aliasView{
			Name:      alias,
			Strategy:  aiAliasStrategies[alias],
			FreeOnly:  freeOnly,
			Models:    models,
			Fallbacks: catalog.Fallbacks[alias],
		}
		if freeOnly {
			view.FreeCapacity = catalog.freeCapacityAvailable()
		}
		aliases = append(aliases, view)
	}

	writeAIJSON(w, http.StatusOK, map[string]any{
		"object":        "list",
		"aliases":       aliases,
		"deployments":   catalog.Deployments,
		"warnings":      catalog.Warnings,
		"free_capacity": catalog.freeCapacityAvailable(),
	})
}

// HandleProviders lists providers with credential presence (never values).
func (p *aiPlane) HandleProviders(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}
	catalog, ok := p.requireAI(w)
	if !ok {
		return
	}

	type providerView struct {
		Name         string `json:"name"`
		Deployments  int    `json:"deployments"`
		FreeEligible bool   `json:"free_eligible"`
		Configured   bool   `json:"credential_configured"`
	}
	views := make([]providerView, 0, len(catalog.providers()))
	for _, name := range catalog.providers() {
		view := providerView{Name: name, FreeEligible: true}
		for _, deployment := range catalog.Deployments {
			if deployment.Provider != name {
				continue
			}
			view.Deployments++
			if !deployment.FreeEligible {
				view.FreeEligible = false
			}
			if deployment.CredentialConfigured() {
				view.Configured = true
			}
		}
		views = append(views, view)
	}
	writeAIJSON(w, http.StatusOK, map[string]any{"providers": views})
}

// HandleStatus reports engine reachability plus catalog health.
func (p *aiPlane) HandleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}

	status := map[string]any{
		"service":  "mw-ai",
		"engine":   "bifrost",
		"upstream": p.baseURL,
	}
	catalog, err := p.snapshot()
	if err != nil {
		status["configured"] = false
		status["error"] = err.Error()
		status["engine_reachable"] = false
		writeAIJSON(w, http.StatusOK, status)
		return
	}

	status["configured"] = true
	status["aliases_total"] = len(catalog.aliases())
	status["deployments_total"] = len(catalog.Deployments)
	status["free_capacity_available"] = catalog.freeCapacityAvailable()
	status["warnings"] = catalog.Warnings

	req, err := p.upstreamGet(r, "/health/liveliness")
	if err != nil {
		status["engine_reachable"] = false
		writeAIJSON(w, http.StatusOK, status)
		return
	}
	resp, err := p.apiClient.Do(req)
	if err != nil {
		status["engine_reachable"] = false
		writeAIJSON(w, http.StatusOK, status)
		return
	}
	defer resp.Body.Close()
	status["engine_reachable"] = resp.StatusCode < 400
	status["engine_status"] = resp.StatusCode
	writeAIJSON(w, http.StatusOK, status)
}

// HandleUsage aggregates runtime spend logs for the requested window.
func (p *aiPlane) HandleUsage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}
	if _, ok := p.requireAI(w); !ok {
		return
	}

	hours := 24
	if raw := strings.TrimSpace(r.URL.Query().Get("hours")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 24*90 {
			hours = parsed
		}
	}
	end := time.Now().UTC()
	start := end.Add(-time.Duration(hours) * time.Hour)
	path := fmt.Sprintf("/spend/logs?start_date=%s&end_date=%s",
		url.QueryEscape(start.Format(time.RFC3339)), url.QueryEscape(end.Format(time.RFC3339)))

	req, err := p.upstreamGet(r, path)
	if err != nil {
		writeAIError(w, http.StatusInternalServerError, "internal_error", "cannot build upstream request")
		return
	}
	resp, err := p.apiClient.Do(req)
	if err != nil {
		writeAIJSON(w, http.StatusOK, map[string]any{
			"available": false, "reason": "AI engine is unreachable", "window_hours": hours,
		})
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		// The runtime keeps no spend log of its own.
		writeAIJSON(w, http.StatusOK, map[string]any{
			"available": false, "reason": "usage history is not enabled on the AI engine", "window_hours": hours,
		})
		return
	}

	var logs []map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&logs); err != nil {
		writeAIJSON(w, http.StatusOK, map[string]any{
			"available": false, "reason": "usage history could not be decoded", "window_hours": hours,
		})
		return
	}

	requests, failed, promptTokens, completionTokens := 0, 0, 0, 0
	spend := 0.0
	for _, entry := range logs {
		requests++
		if status, _ := entry["status"].(string); status != "" && status != "success" {
			failed++
		}
		promptTokens += intFromAny(entry["prompt_tokens"])
		completionTokens += intFromAny(entry["completion_tokens"])
		spend += floatFromAny(entry["spend"])
	}
	writeAIJSON(w, http.StatusOK, map[string]any{
		"available":         true,
		"window_hours":      hours,
		"requests":          requests,
		"successful":        requests - failed,
		"failed":            failed,
		"prompt_tokens":     promptTokens,
		"completion_tokens": completionTokens,
		"spend_usd":         spend,
	})
}

func intFromAny(v any) int {
	switch typed := v.(type) {
	case float64:
		return int(typed)
	case int:
		return typed
	case json.Number:
		if parsed, err := typed.Int64(); err == nil {
			return int(parsed)
		}
	}
	return 0
}

func floatFromAny(v any) float64 {
	switch typed := v.(type) {
	case float64:
		return typed
	case int:
		return float64(typed)
	case json.Number:
		if parsed, err := typed.Float64(); err == nil {
			return parsed
		}
	}
	return 0
}
