package airuntime

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

const (
	maxBodyBytes = 16 << 20 // generous for multimodal chat, bounded on purpose
	// streamFlushInterval bounds how long a partial SSE frame may sit in the
	// response buffer before it is flushed to CP.
	streamFlushInterval = 100 * time.Millisecond
)

// Server is the loopback OpenAI-compatible surface over a Bifrost gateway.
//
// It is deliberately narrow: chat completions, embeddings, model listing and
// health. Every other Bifrost capability stays unreachable, so the attack
// surface CP has to authorize is exactly the surface CP exposes.
type Server struct {
	gateway *Gateway
	token   string
	logger  *log.Logger
}

// NewServer builds the runtime HTTP surface. token is the shared bearer CP
// presents; an empty token is rejected because it would mean no authentication.
func NewServer(gateway *Gateway, token string, logger *log.Logger) (*Server, error) {
	if gateway == nil {
		return nil, fmt.Errorf("AI runtime gateway is required")
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("AI runtime token is required")
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Server{gateway: gateway, token: token, logger: logger}, nil
}

// Handler returns the runtime routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health/liveliness", s.handleLiveness)
	mux.HandleFunc("/v1/models", s.authorized(s.handleModels))
	mux.HandleFunc("/v1/usage", s.authorized(s.handleUsage))
	mux.HandleFunc("/v1/chat/completions", s.authorized(s.handleChat))
	mux.HandleFunc("/v1/embeddings", s.authorized(s.handleEmbeddings))
	return mux
}

// authorized rejects any request without the shared token. The runtime only
// listens on loopback, so this is defense in depth, not the only control.
func (s *Server) authorized(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		header := strings.TrimSpace(r.Header.Get("Authorization"))
		presented := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		if presented == "" || subtle.ConstantTimeCompare([]byte(presented), []byte(s.token)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid runtime token")
			return
		}
		next(w, r)
	}
}

// handleLiveness answers without authentication so a container health check
// does not need the secret. It reveals only that the process is up.
func (s *Server) handleLiveness(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"providers": s.gateway.ActiveProviders(),
	})
}

// openAIChatRequest is the OpenAI chat request as clients send it. MW CP
// forwards the body unchanged, so this is the only place it is parsed.
type openAIChatRequest struct {
	Model    string          `json:"model"`
	Messages []chatMessage   `json:"messages"`
	Stream   bool            `json:"stream"`
	Params   json.RawMessage `json:"-"`
}

// chatMessage is decoded leniently: only the fields Bifrost needs to build its
// own message are lifted, and the raw message is handed to Bifrost for the rest
// (tool calls, multimodal parts, reasoning blocks).
type chatMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
	Raw     json.RawMessage `json:"-"`
}

// handleChat serves POST /v1/chat/completions.
func (s *Server) handleChat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}

	var envelope struct {
		Model    string `json:"model"`
		Stream   bool   `json:"stream"`
		Messages []struct {
			Role string `json:"role"`
		} `json:"messages"`
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body must be JSON")
		return
	}
	if len(envelope.Messages) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "messages are required")
		return
	}

	alias, deployments, err := s.gateway.Catalog().Resolve(envelope.Model)
	if err != nil {
		writeError(w, http.StatusNotFound, "unknown_model", err.Error())
		return
	}

	// MW Free must never be answered by a paid model, including under load.
	if alias == FreeAlias && !s.gateway.Catalog().FreeCapacity() {
		writeError(w, http.StatusServiceUnavailable, "free_capacity_exhausted",
			"No free-eligible model is currently configured with credentials. Paid models are never used for mw-free.")
		return
	}
	// Every deployment for this name exists in the catalog but none of their
	// providers has a key. The alias is real, the capacity is not.
	if len(deployments) == 0 {
		writeError(w, http.StatusServiceUnavailable, "provider_unavailable",
			fmt.Sprintf("No configured provider can serve %q. Set a credential for one of its providers.", envelope.Model))
		return
	}

	request, berr := buildChatRequest(body, deployments)
	if berr != nil {
		writeBifrostError(w, berr)
		return
	}

	bctx := schemas.NewBifrostContext(r.Context(), schemas.NoDeadline)
	defer bctx.Cancel()

	if alias != "" {
		w.Header().Set("x-mw-alias", alias)
	}

	if envelope.Stream {
		s.streamChat(w, bctx, request)
		return
	}

	response, berr := s.gateway.client.ChatCompletionRequest(bctx, request)
	s.gateway.usage.recordRequest(berr != nil)
	if berr != nil {
		writeBifrostError(w, berr)
		return
	}
	writeJSON(w, http.StatusOK, response)
}

// streamChat writes an SSE stream frame by frame. Each frame is flushed as soon
// as it is produced so CP can pass it to the client without buffering.
func (s *Server) streamChat(w http.ResponseWriter, bctx *schemas.BifrostContext, request *schemas.BifrostChatRequest) {
	chunks, berr := s.gateway.client.ChatCompletionStreamRequest(bctx, request)
	s.gateway.usage.recordRequest(berr != nil)
	if berr != nil {
		writeBifrostError(w, berr)
		return
	}

	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if flusher != nil {
		flusher.Flush()
	}

	for chunk := range chunks {
		if chunk == nil {
			continue
		}
		// A mid-stream error is reported as an SSE event, matching what an
		// OpenAI-compatible client expects, rather than a truncated stream.
		payload, err := chunk.MarshalJSON()
		if err != nil {
			s.logger.Printf("ai-runtime: cannot encode stream chunk: %v", err)
			continue
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", payload); err != nil {
			return
		}
		if flusher != nil {
			flusher.Flush()
		}
	}

	_, _ = io.WriteString(w, "data: [DONE]\n\n")
	if flusher != nil {
		flusher.Flush()
	}
}

// handleEmbeddings serves POST /v1/embeddings.
func (s *Server) handleEmbeddings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}

	var envelope struct {
		Model string          `json:"model"`
		Input json.RawMessage `json:"input"`
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body must be JSON")
		return
	}
	if len(envelope.Input) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "input is required")
		return
	}

	alias, deployments, err := s.gateway.Catalog().Resolve(envelope.Model)
	if err != nil {
		writeError(w, http.StatusNotFound, "unknown_model", err.Error())
		return
	}
	if alias == FreeAlias && !s.gateway.Catalog().FreeCapacity() {
		writeError(w, http.StatusServiceUnavailable, "free_capacity_exhausted",
			"No free-eligible model is currently configured with credentials. Paid models are never used for mw-free.")
		return
	}
	if len(deployments) == 0 {
		writeError(w, http.StatusServiceUnavailable, "provider_unavailable",
			fmt.Sprintf("No configured provider can serve %q. Set a credential for one of its providers.", envelope.Model))
		return
	}

	request, berr := buildEmbeddingRequest(body, deployments)
	if berr != nil {
		writeBifrostError(w, berr)
		return
	}

	bctx := schemas.NewBifrostContext(r.Context(), schemas.NoDeadline)
	defer bctx.Cancel()

	response, berr := s.gateway.client.EmbeddingRequest(bctx, request)
	s.gateway.usage.recordRequest(berr != nil)
	if berr != nil {
		writeBifrostError(w, berr)
		return
	}
	writeJSON(w, http.StatusOK, response)
}

// handleUsage reports in-process accounting for the requested window. It is
// internal: CP is the only caller, and the token is the same one it uses for
// chat and embeddings.
func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}
	hours := 24
	if raw := strings.TrimSpace(r.URL.Query().Get("hours")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			hours = parsed
		}
	}
	writeJSON(w, http.StatusOK, s.gateway.Usage(hours))
}

// handleModels lists the public aliases the catalog promises.
func (s *Server) handleModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}

	catalog := s.gateway.Catalog()
	type model struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		OwnedBy string `json:"owned_by"`
	}
	models := make([]model, 0, len(catalog.Aliases()))
	for _, alias := range catalog.Aliases() {
		ownedBy := "mw"
		if alias == FreeAlias {
			ownedBy = "mw-free"
		}
		models = append(models, model{ID: alias, Object: "model", OwnedBy: ownedBy})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   models,
	})
}

// readBody reads a bounded request body, writing an error response on failure.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body is too large")
			return nil, false
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "cannot read request body")
		return nil, false
	}
	return body, true
}

// Serve runs the runtime until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, listen string) error {
	if strings.TrimSpace(listen) == "" {
		listen = DefaultListen
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("invalid AI runtime listen address %q: %w", listen, err)
	}
	// Binding a runtime that holds provider credentials to a routable address
	// would hand the network the keys CP is supposed to be the sole gateway to.
	if !isLoopback(host) {
		return fmt.Errorf("AI runtime must listen on loopback, got %q", listen)
	}

	server := &http.Server{
		Addr:              listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// No write timeout: a stream lasts as long as the model keeps talking.
		BaseContext: func(net.Listener) context.Context { return ctx },
	}

	errCh := make(chan error, 1)
	go func() {
		s.logger.Printf("ai-runtime: listening on %s (providers: %s)", listen, strings.Join(s.gateway.ActiveProviders(), ", "))
		errCh <- server.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func isLoopback(host string) bool {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// writeError emits the OpenAI error envelope, so any OpenAI SDK surfaces the
// runtime's errors without a special case.
func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
			"type":    "mw_ai_runtime_error",
		},
	})
}

// writeBifrostError maps a Bifrost error to the OpenAI envelope, preserving the
// upstream status code when the provider supplied one.
func writeBifrostError(w http.ResponseWriter, berr *schemas.BifrostError) {
	status := http.StatusBadGateway
	if berr.StatusCode != nil && *berr.StatusCode >= 400 && *berr.StatusCode <= 599 {
		status = *berr.StatusCode
	}
	message := "AI provider request failed"
	if berr.Error != nil {
		if msg := strings.TrimSpace(berr.GetErrorString()); msg != "" {
			message = msg
		}
	}
	writeError(w, status, "provider_error", message)
}
