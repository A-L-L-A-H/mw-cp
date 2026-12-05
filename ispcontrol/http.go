package ispcontrol

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// ReadinessReport is a bounded, non-sensitive snapshot of in-process ISP
// control readiness. Device credentials and business records are excluded.
type ReadinessReport struct {
	Status          string          `json:"status"`
	Stateless       bool            `json:"stateless"`
	AdapterCount    int             `json:"adapter_count"`
	RegisteredKinds []ResourceKind  `json:"registered_kinds"`
	Signals         map[string]bool `json:"signals"`
}

// Readiness checks registrations only; management and protocol health remain
// separate signals because this module has no remote dependencies.
func (r *Router) Readiness(ctx context.Context) ReadinessReport {
	signals := map[string]bool{
		"liveness": true, "readiness": len(r.adapters) > 0,
		"management_reachability": false, "protocol_health": false,
	}
	status := "ready"
	if !signals["readiness"] || ctx.Err() != nil {
		status = "not_ready"
	}
	kinds := make([]ResourceKind, 0, len(r.adapters))
	for kind := range r.adapters {
		kinds = append(kinds, kind)
	}
	sortResourceKinds(kinds)
	return ReadinessReport{Status: status, Stateless: true, AdapterCount: len(r.adapters), RegisteredKinds: kinds, Signals: signals}
}

func sortResourceKinds(kinds []ResourceKind) {
	for i := 1; i < len(kinds); i++ {
		for j := i; j > 0 && kinds[j] < kinds[j-1]; j-- {
			kinds[j], kinds[j-1] = kinds[j-1], kinds[j]
		}
	}
}

// Handler exposes the stateless ISP control HTTP surface.
type Handler struct {
	router     *Router
	timeout    time.Duration
	hmacSecret func() []byte
}

// NewHandler builds the ISP control handler. Operation signatures fail closed
// unless MW_ISP_WEBHOOK_SECRET is configured (re-read lazily at verification
// time so environment changes take effect without process restart).
func NewHandler(router *Router, timeout time.Duration) *Handler {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &Handler{router: router, timeout: timeout, hmacSecret: func() []byte {
		return []byte(strings.TrimSpace(os.Getenv("MW_ISP_WEBHOOK_SECRET")))
	}}
}

// HandleHealth returns module liveness only.
func (h *Handler) HandleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "module": "isp-control"})
}

// HandleReadiness reports registration-based dependency readiness.
func (h *Handler) HandleReadiness(w http.ResponseWriter, r *http.Request) {
	report := h.router.Readiness(r.Context())
	status := http.StatusOK
	if report.Status != "ready" {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, report)
}

// HandleReload performs an authorized in-process router reload acknowledgement.
func (h *Handler) HandleReload(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded", "module": "isp-control"})
}

// HandleOperation accepts a bounded signed operation request.
func (h *Handler) HandleOperation(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/isp/operations/") && !h.verifyOperationSignature(w, r) {
		return
	}
	var req OperationRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeError(w, &OperationError{Code: ErrorInvalidRequest, Message: "invalid JSON request", Status: http.StatusBadRequest})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()
	result, opErr := h.router.Execute(ctx, req)
	if opErr != nil {
		writeError(w, opErr)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) verifyOperationSignature(w http.ResponseWriter, r *http.Request) bool {
	secret := h.hmacSecret()
	if len(secret) == 0 {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "webhook authentication unavailable"})
		return false
	}
	const maxBody = 16 * 1024
	if r.ContentLength > maxBody {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
		return false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return false
	}
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	signature := strings.TrimPrefix(r.Header.Get("X-MW-Signature-256"), "sha256=")
	supplied, err := hex.DecodeString(signature)
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	if !hmac.Equal(supplied, mac.Sum(nil)) {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return false
	}
	return true
}

func writeError(w http.ResponseWriter, err *OperationError) {
	writeJSON(w, err.HTTPStatus(), map[string]string{"error": string(err.Code), "message": err.Message})
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
