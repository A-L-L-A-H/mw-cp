package controlplane

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"moonwitness-control-plane/ent"
	"moonwitness-control-plane/ent/app"
	"moonwitness-control-plane/ent/customdomain"
	"moonwitness-control-plane/ent/deployment"
	"moonwitness-control-plane/internal/auth"
)

// ActivationHandlers holds the dependencies for activation endpoints.
// Constructed by the app wiring layer and registered via SetActivationRoutesBuilder.
type ActivationHandlers struct {
	Client    *ent.Client
	DB        *sql.DB
	Sessions  *auth.SessionManager
	Setup     auth.SetupService
	Flags     ActivationFlags
	Version   string
	BuildDate string
	StartedAt time.Time
	// CaddyAdminURL is the optional Caddy Admin API base URL used for the
	// real caddyReconcile health probe. Empty means reconciliation is not configured.
	CaddyAdminURL string
	// CaddyReconciler is the optional reconciler for Caddy route reconciliation.
	// When set, the health endpoint uses its LastResult() to report caddyReconcile status.
	CaddyReconciler *CaddyReconciler
}

// SetupRequest is the JSON body for POST /api/auth/setup.
type SetupRequest struct {
	Token      string `json:"token"`
	Name       string `json:"name"`
	Email      string `json:"email"`
	RIDSubject string `json:"ridSubject"`
	Password   string `json:"password"`
}

// SetupResponse is the JSON response for successful setup.
type SetupResponse struct {
	Viewer        auth.Viewer `json:"viewer"`
	SessionCookie string      `json:"sessionCookie"`
}

// LoginRequest is the JSON body for POST /api/auth/login.
type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	RIDToken string `json:"ridToken"`
}

// LoginResponse is the JSON response for successful login.
type LoginResponse struct {
	Viewer    auth.Viewer `json:"viewer"`
	CSRFToken string      `json:"csrfToken"`
}

// StatusResponse is the JSON response for GET /api/status.
type StatusResponse struct {
	App        AppStatus        `json:"app"`
	Activation ActivationStatus `json:"activation"`
	Setup      SetupStatus      `json:"setup"`
}

type AppStatus struct {
	Version       string `json:"version"`
	UptimeSeconds int64  `json:"uptimeSeconds"`
	Database      string `json:"database"`
	Docker        string `json:"docker"`
}

type ActivationStatus struct {
	V21Enabled          bool `json:"v21Enabled"`
	DynamicCaddyEnabled bool `json:"dynamicCaddyEnabled"`
	MWUIEmbeddedEnabled bool `json:"mwuiEmbeddedEnabled"`
}

type SetupStatus struct {
	Completed  bool   `json:"completed"`
	OwnerEmail string `json:"ownerEmail,omitempty"`
}

// AppsListResponse is the JSON response for GET /api/apps.
type AppsListResponse struct {
	Apps []AppInfo `json:"apps"`
}

type AppInfo struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Slug          string   `json:"slug"`
	Status        string   `json:"status"`
	Image         string   `json:"image"`
	Port          int      `json:"port"`
	MinInstances  int      `json:"minInstances"`
	CreatedAt     string   `json:"createdAt"`
	UpdatedAt     string   `json:"updatedAt"`
	CustomDomains []string `json:"customDomains"`
}

// AppCreateRequest is the JSON body for POST /api/apps.
type AppCreateRequest struct {
	Name         string            `json:"name"`
	Slug         string            `json:"slug"`
	Image        string            `json:"image"`
	Port         int               `json:"port"`
	Env          map[string]string `json:"env"`
	MinInstances int               `json:"minInstances"`
}

// AppCreateResponse is the JSON response for POST /api/apps.
type AppCreateResponse struct {
	App           AppInfo `json:"app"`
	DeploymentID  string  `json:"deploymentId"`
	CorrelationID string  `json:"correlationId"`
}

// DomainsListResponse is the JSON response for GET /api/domains.
type DomainsListResponse struct {
	Domains []DomainInfo `json:"domains"`
}

type DomainInfo struct {
	ID                 string `json:"id"`
	AppID              string `json:"appId"`
	Domain             string `json:"domain"`
	Status             string `json:"status"`
	VerificationMethod string `json:"verificationMethod"`
	VerifiedAt         string `json:"verifiedAt,omitempty"`
	ExpiresAt          string `json:"expiresAt,omitempty"`
}

// HealthResponse is the JSON response for GET /api/health.
type HealthResponse struct {
	Status    string            `json:"status"`
	Checks    map[string]string `json:"checks"`
	Timestamp string            `json:"timestamp"`
}

// RollbackRequest is the JSON body for POST /api/rollback.
type RollbackRequest struct {
	AppID        string `json:"appId"`
	DeploymentID string `json:"deploymentId,omitempty"`
}

// RollbackResponse is the JSON response for POST /api/rollback.
type RollbackResponse struct {
	App           AppInfo `json:"app"`
	DeploymentID  string  `json:"deploymentId"`
	CorrelationID string  `json:"correlationId"`
}

// ErrorResponse is the standard error format.
type ErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// NewActivationHandlers creates the activation handlers with all dependencies.
func NewActivationHandlers(deps ActivationDeps) *ActivationHandlers {
	return &ActivationHandlers{
		Client:          deps.Client,
		DB:              deps.DB,
		Sessions:        deps.Sessions,
		Setup:           deps.Setup,
		Flags:           deps.Flags,
		Version:         deps.Version,
		BuildDate:       deps.BuildDate,
		StartedAt:       deps.StartedAt,
		CaddyAdminURL:   deps.CaddyAdminURL,
		CaddyReconciler: deps.CaddyReconciler,
	}
}

// Routes returns the 10 activation endpoints per contract §2.
func (h *ActivationHandlers) Routes() []Route {
	return []Route{
		{Pattern: "GET /api/auth/status", Access: auth.AccessPublic, Handler: http.HandlerFunc(h.handleAuthStatus)},
		{Pattern: "POST /api/auth/setup", Access: auth.AccessSetup, Handler: http.HandlerFunc(h.handleAuthSetup)},
		{Pattern: "POST /api/auth/login", Access: auth.AccessPublic, Handler: http.HandlerFunc(h.handleAuthLogin)},
		{Pattern: "POST /api/auth/logout", Access: auth.AccessWebSession, Handler: http.HandlerFunc(h.handleAuthLogout)},
		{Pattern: "GET /api/status", Access: auth.AccessWebSession, Handler: http.HandlerFunc(h.handleStatus)},
		{Pattern: "GET /api/apps", Access: auth.AccessWebSession, Handler: http.HandlerFunc(h.handleAppsList)},
		{Pattern: "POST /api/apps", Access: auth.AccessWebSession, Handler: http.HandlerFunc(h.handleAppCreate)},
		{Pattern: "GET /api/domains", Access: auth.AccessWebSession, Handler: http.HandlerFunc(h.handleDomainsList)},
		{Pattern: "GET /api/health", Access: auth.AccessPublic, Handler: http.HandlerFunc(h.handleHealth)},
		{Pattern: "POST /api/rollback", Access: auth.AccessWebSession, Handler: http.HandlerFunc(h.handleRollback)},
	}
}

func (h *ActivationHandlers) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.writeError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}

	needsSetup, err := h.Setup.NeedsSetup(r.Context())
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "internal error", "INTERNAL_ERROR")
		return
	}

	resp := map[string]any{
		"setupRequired": needsSetup,
		"version":       h.Version,
		"buildDate":     h.BuildDate,
	}
	h.writeJSON(w, http.StatusOK, resp)
}

func (h *ActivationHandlers) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}

	var req SetupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid json", "VALIDATION_FAILED")
		return
	}

	// Validate required fields per contract
	if req.Token == "" || req.Email == "" {
		h.writeError(w, http.StatusBadRequest, "token and email are required", "VALIDATION_FAILED")
		return
	}

	if req.Name == "" {
		req.Name = "Owner"
	}

	if len(req.Password) > 0 && len(req.Password) < 12 {
		h.writeError(w, http.StatusBadRequest, "password must be at least 12 characters", "VALIDATION_FAILED")
		return
	}

	// Email format validation (basic)
	if !strings.Contains(req.Email, "@") {
		h.writeError(w, http.StatusBadRequest, "invalid email format", "VALIDATION_FAILED")
		return
	}

	viewer, err := h.Setup.CompleteSetup(r.Context(), auth.SetupInput{
		Token:      req.Token,
		Name:       req.Name,
		Email:      req.Email,
		RIDSubject: req.RIDSubject,
		Password:   req.Password,
	})
	if err != nil {
		msg := err.Error()
		var code string
		switch {
		case strings.Contains(msg, "owner already exists"):
			code = "SETUP_CLOSED"
			w.WriteHeader(http.StatusForbidden)
		case strings.Contains(msg, "invalid, expired or already used"):
			code = "INVALID_TOKEN"
			w.WriteHeader(http.StatusBadRequest)
		case strings.Contains(msg, "email"):
			code = "EMAIL_EXISTS"
			w.WriteHeader(http.StatusConflict)
		default:
			code = "VALIDATION_FAILED"
			w.WriteHeader(http.StatusBadRequest)
		}
		h.writeError(w, 0, msg, code)
		return
	}

	// Issue session cookie
	sessionToken, err := h.Sessions.Issue(r.Context(), viewer)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "session issue failed", "INTERNAL_ERROR")
		return
	}

	// Issue CSRF token
	csrfToken, err := auth.GenerateCSRFToken()
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "csrf token generation failed", "INTERNAL_ERROR")
		return
	}

	auth.SetSessionCookie(w, sessionToken)
	auth.SetCSRFCookie(w, csrfToken)

	// Write evidence event
	h.writeEvidence(r.Context(), viewer.Subject, "setup.complete", "user", viewer.Subject, viewer.Subject, map[string]any{}, map[string]any{
		"email":      req.Email,
		"ridSubject": req.RIDSubject,
	})

	resp := SetupResponse{
		Viewer:        viewer,
		SessionCookie: fmt.Sprintf("%s=%s; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=43200", auth.SessionCookieName, sessionToken),
	}
	h.writeJSON(w, http.StatusCreated, resp)
}

func (h *ActivationHandlers) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}

	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid json", "VALIDATION_FAILED")
		return
	}

	if req.Email == "" || req.Password == "" {
		h.writeError(w, http.StatusBadRequest, "email and password are required", "VALIDATION_FAILED")
		return
	}

	if h.Sessions == nil || h.DB == nil {
		h.writeError(w, http.StatusBadRequest, "setup required", "SETUP_REQUIRED")
		return
	}
	needsSetup, err := h.Setup.NeedsSetup(r.Context())
	if err != nil || needsSetup {
		h.writeError(w, http.StatusBadRequest, "setup required", "SETUP_REQUIRED")
		return
	}
	viewer, err := auth.LoginOwner(r.Context(), h.DB, req.Email, req.Password)
	if err != nil {
		h.writeError(w, http.StatusUnauthorized, "invalid credentials", "INVALID_CREDENTIALS")
		return
	}
	sessionToken, err := h.Sessions.Issue(r.Context(), viewer)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "session issue failed", "INTERNAL_ERROR")
		return
	}
	csrfToken, err := auth.GenerateCSRFToken()
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "csrf token generation failed", "INTERNAL_ERROR")
		return
	}
	auth.SetSessionCookie(w, sessionToken)
	auth.SetCSRFCookie(w, csrfToken)
	h.writeJSON(w, http.StatusOK, LoginResponse{Viewer: viewer, CSRFToken: csrfToken})
}

func (h *ActivationHandlers) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}

	// Get viewer from context for evidence
	viewer, ok := auth.ViewerFromContext(r.Context())
	if !ok {
		h.writeError(w, http.StatusUnauthorized, "unauthorized", "UNAUTHORIZED")
		return
	}

	auth.ClearSessionCookie(w)
	auth.ClearCSRFCookie(w)

	// Write evidence event for logout
	h.writeEvidence(r.Context(), viewer.Subject, "auth.logout", "user", viewer.Subject, viewer.Subject, map[string]any{}, map[string]any{})

	w.WriteHeader(http.StatusNoContent)
}

func (h *ActivationHandlers) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.writeError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}

	viewer, ok := auth.ViewerFromContext(r.Context())
	if !ok {
		h.writeError(w, http.StatusUnauthorized, "unauthorized", "UNAUTHORIZED")
		return
	}

	uptime := time.Since(h.StartedAt).Seconds()

	// Probe raw DB connectivity (Ent queries are privacy-gated and /api/health is public).
	dbStatus := "unknown"
	if h.DB != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := h.DB.PingContext(ctx); err != nil {
			dbStatus = "fail"
		}
	} else if h.Client == nil {
		dbStatus = "fail"
	}

	// Docker executor is not implemented in phase 1; report honestly instead of claiming reachable.
	dockerStatus := "stale"

	resp := StatusResponse{
		App: AppStatus{
			Version:       h.Version,
			UptimeSeconds: int64(uptime),
			Database:      dbStatus,
			Docker:        dockerStatus,
		},
		Activation: ActivationStatus{
			V21Enabled:          h.Flags.V21Enabled,
			DynamicCaddyEnabled: h.Flags.DynamicCaddyEnabled,
			MWUIEmbeddedEnabled: h.Flags.MWUIEmbeddedEnabled,
		},
		Setup: SetupStatus{
			Completed:  true,
			OwnerEmail: viewer.Subject, // Placeholder
		},
	}
	h.writeJSON(w, http.StatusOK, resp)
}

func (h *ActivationHandlers) handleAppsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.writeError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}

	viewer, ok := auth.ViewerFromContext(r.Context())
	if !ok {
		h.writeError(w, http.StatusUnauthorized, "unauthorized", "UNAUTHORIZED")
		return
	}

	ctx := r.Context()
	apps, err := h.Client.App.Query().
		Where(app.TenantIDEQ(viewer.TenantID)).
		WithDeployments(func(q *ent.DeploymentQuery) {
			q.Order(ent.Desc(deployment.FieldCreatedAt)).Limit(1)
		}).
		WithCustomDomains().
		All(ctx)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to list apps", "INTERNAL_ERROR")
		return
	}

	var appInfos []AppInfo
	for _, a := range apps {
		status := a.Status
		image := a.Image
		if image == "" && len(a.Edges.Deployments) > 0 {
			image = a.Edges.Deployments[0].Image
		}
		if status == "" && len(a.Edges.Deployments) > 0 {
			status = a.Edges.Deployments[0].Status
		}

		var domains []string
		for _, d := range a.Edges.CustomDomains {
			domains = append(domains, d.Domain)
		}

		appInfos = append(appInfos, AppInfo{
			ID:            a.ID,
			Name:          a.Name,
			Slug:          a.Slug,
			Status:        status,
			Image:         image,
			Port:          a.Port,
			MinInstances:  a.MinInstances,
			CreatedAt:     a.CreatedAt.UTC().Format(time.RFC3339),
			UpdatedAt:     a.UpdatedAt.UTC().Format(time.RFC3339),
			CustomDomains: domains,
		})
	}

	h.writeJSON(w, http.StatusOK, AppsListResponse{Apps: appInfos})
}

func (h *ActivationHandlers) handleAppCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}

	viewer, ok := auth.ViewerFromContext(r.Context())
	if !ok {
		h.writeError(w, http.StatusUnauthorized, "unauthorized", "UNAUTHORIZED")
		return
	}

	var req AppCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid json", "VALIDATION_FAILED")
		return
	}

	// Validate per contract
	if req.Name == "" || len(req.Name) > 63 {
		h.writeError(w, http.StatusBadRequest, "name must be 1-63 characters", "VALIDATION_FAILED")
		return
	}
	if req.Slug == "" || len(req.Slug) > 63 {
		h.writeError(w, http.StatusBadRequest, "slug must be 1-63 characters", "VALIDATION_FAILED")
		return
	}
	if req.Image == "" {
		h.writeError(w, http.StatusBadRequest, "image is required", "VALIDATION_FAILED")
		return
	}
	if req.Port <= 0 || req.Port > 65535 {
		req.Port = 8080
	}
	if req.MinInstances < 0 || req.MinInstances > 10 {
		req.MinInstances = 0
	}

	// Validate slug format (DNS label)
	if !isValidDNSLabel(req.Slug) {
		h.writeError(w, http.StatusBadRequest, "slug must be a valid DNS label", "VALIDATION_FAILED")
		return
	}

	// Check slug uniqueness per tenant
	ctx := r.Context()
	existing, err := h.Client.App.Query().
		Where(app.TenantIDEQ(viewer.TenantID), app.SlugEQ(req.Slug)).
		Exist(ctx)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "internal error", "INTERNAL_ERROR")
		return
	}
	if existing {
		h.writeError(w, http.StatusConflict, "slug already exists", "NAME_CONFLICT")
		return
	}

	correlationID := uuid.New().String()
	deploymentID := uuid.New().String()

	// Create app and deployment in transaction
	tx, err := h.Client.Tx(ctx)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to start transaction", "INTERNAL_ERROR")
		return
	}
	// Create app
	createdApp, err := tx.App.Create().
		SetID(uuid.New().String()).
		SetTenantID(viewer.TenantID).
		SetName(req.Name).
		SetSlug(req.Slug).
		SetImage(req.Image).
		SetPort(req.Port).
		SetMinInstances(req.MinInstances).
		SetEnvJSON(req.Env).
		SetStatus("deploying").
		Save(ctx)
	if err != nil {
		_ = tx.Rollback()
		h.writeError(w, http.StatusInternalServerError, "failed to create app", "INTERNAL_ERROR")
		return
	}

	// Create deployment record
	_, err = tx.Deployment.Create().
		SetID(deploymentID).
		SetAppID(createdApp.ID).
		SetTenantID(viewer.TenantID).
		SetAction("deploy").
		SetImage(req.Image).
		SetStatus("pending").
		Save(ctx)
	if err != nil {
		_ = tx.Rollback()
		h.writeError(w, http.StatusInternalServerError, "failed to create deployment", "INTERNAL_ERROR")
		return
	}

	// Write evidence event
	_, err = tx.EvidenceEvent.Create().
		SetID(uuid.New().String()).
		SetTenantID(viewer.TenantID).
		SetActorSubject(viewer.Subject).
		SetAction("app.deploy").
		SetResourceType("app").
		SetResourceID(createdApp.ID).
		SetCorrelationID(correlationID).
		SetConfigDiff(map[string]any{
			"image":        req.Image,
			"port":         req.Port,
			"minInstances": req.MinInstances,
		}).
		SetPayload(map[string]any{
			"name": req.Name,
			"slug": req.Slug,
		}).
		Save(ctx)
	if err != nil {
		_ = tx.Rollback()
		h.writeError(w, http.StatusInternalServerError, "failed to create evidence event", "INTERNAL_ERROR")
		return
	}

	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to commit transaction", "INTERNAL_ERROR")
		return
	}

	resp := AppCreateResponse{
		App: AppInfo{
			ID:           createdApp.ID,
			Name:         createdApp.Name,
			Slug:         createdApp.Slug,
			Status:       createdApp.Status,
			Image:        createdApp.Image,
			Port:         createdApp.Port,
			MinInstances: createdApp.MinInstances,
			CreatedAt:    createdApp.CreatedAt.UTC().Format(time.RFC3339),
			UpdatedAt:    createdApp.UpdatedAt.UTC().Format(time.RFC3339),
		},
		DeploymentID:  deploymentID,
		CorrelationID: correlationID,
	}
	h.writeJSON(w, http.StatusCreated, resp)
}

func (h *ActivationHandlers) handleDomainsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.writeError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}

	viewer, ok := auth.ViewerFromContext(r.Context())
	if !ok {
		h.writeError(w, http.StatusUnauthorized, "unauthorized", "UNAUTHORIZED")
		return
	}

	ctx := r.Context()
	domains, err := h.Client.CustomDomain.Query().
		Where(customdomain.TenantIDEQ(viewer.TenantID)).
		WithApp().
		All(ctx)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to list domains", "INTERNAL_ERROR")
		return
	}

	var domainInfos []DomainInfo
	for _, d := range domains {
		var verifiedAt, expiresAt string
		if d.VerifiedAt != nil {
			verifiedAt = d.VerifiedAt.UTC().Format(time.RFC3339)
		}
		if d.ExpiresAt != nil {
			expiresAt = d.ExpiresAt.UTC().Format(time.RFC3339)
		}

		domainInfos = append(domainInfos, DomainInfo{
			ID:                 d.ID,
			AppID:              d.AppID,
			Domain:             d.Domain,
			Status:             string(d.Status),
			VerificationMethod: string(d.VerificationMethod),
			VerifiedAt:         verifiedAt,
			ExpiresAt:          expiresAt,
		})
	}

	h.writeJSON(w, http.StatusOK, DomainsListResponse{Domains: domainInfos})
}

func (h *ActivationHandlers) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.writeError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	checks := map[string]string{
		"database":       "ok",
		"docker":         "stale",
		"caddyReconcile": "stale",
	}

	if h.DB != nil {
		if err := h.DB.PingContext(ctx); err != nil {
			checks["database"] = "fail"
		}
	} else if h.Client == nil {
		checks["database"] = "fail"
	}

	// No Docker executor is injected into this handler path, so the control plane
	// cannot verify Docker here; report "stale" honestly instead of claiming OK.
	checks["docker"] = "stale"

	// caddyReconcile: prefer the reconciler's recorded result when available;
	// otherwise perform a real probe against the configured Caddy Admin API.
	if h.CaddyReconciler != nil {
		ok, ran, err := h.CaddyReconciler.LastResult()
		if !ran {
			checks["caddyReconcile"] = "stale"
		} else if err != nil || !ok {
			checks["caddyReconcile"] = "fail"
		} else {
			checks["caddyReconcile"] = "ok"
		}
	} else if strings.TrimSpace(h.CaddyAdminURL) != "" {
		if probeCaddyAdmin(ctx, h.CaddyAdminURL) {
			checks["caddyReconcile"] = "ok"
		} else {
			checks["caddyReconcile"] = "fail"
		}
	}

	// Overall status
	status := "healthy"
	for _, v := range checks {
		if v == "fail" {
			status = "unhealthy"
			break
		}
		if v == "stale" && status == "healthy" {
			status = "degraded"
		}
	}

	resp := HealthResponse{
		Status:    status,
		Checks:    checks,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	h.writeJSON(w, http.StatusOK, resp)
}

// probeCaddyAdmin performs a lightweight reachability check against the Caddy
// Admin API. It returns true only for a 2xx response.
func probeCaddyAdmin(ctx context.Context, adminURL string) bool {
	base := strings.TrimRight(strings.TrimSpace(adminURL), "/")
	if base == "" {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/config/", nil)
	if err != nil {
		return false
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func (h *ActivationHandlers) handleRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}

	viewer, ok := auth.ViewerFromContext(r.Context())
	if !ok {
		h.writeError(w, http.StatusUnauthorized, "unauthorized", "UNAUTHORIZED")
		return
	}

	var req RollbackRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid json", "VALIDATION_FAILED")
		return
	}

	if req.AppID == "" {
		h.writeError(w, http.StatusBadRequest, "appId is required", "VALIDATION_FAILED")
		return
	}

	ctx := r.Context()

	// Verify app belongs to tenant
	appExists, err := h.Client.App.Query().
		Where(app.IDEQ(req.AppID), app.TenantIDEQ(viewer.TenantID)).
		Exist(ctx)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "internal error", "INTERNAL_ERROR")
		return
	}
	if !appExists {
		h.writeError(w, http.StatusNotFound, "app not found", "NOT_FOUND")
		return
	}

	// Find previous deployment (or specified one)
	var targetDeployment *ent.Deployment
	if req.DeploymentID != "" {
		targetDeployment, err = h.Client.Deployment.Query().
			Where(deployment.IDEQ(req.DeploymentID), deployment.AppIDEQ(req.AppID)).
			Only(ctx)
		if err != nil {
			h.writeError(w, http.StatusNotFound, "deployment not found", "NOT_FOUND")
			return
		}
	} else {
		// Get the previous deployment (not the current one)
		deployments, err := h.Client.Deployment.Query().
			Where(deployment.AppIDEQ(req.AppID)).
			Order(ent.Desc(deployment.FieldCreatedAt)).
			Limit(2).
			All(ctx)
		if err != nil {
			h.writeError(w, http.StatusInternalServerError, "internal error", "INTERNAL_ERROR")
			return
		}
		if len(deployments) < 2 {
			h.writeError(w, http.StatusBadRequest, "no previous deployment to rollback to", "NO_PREVIOUS_DEPLOYMENT")
			return
		}
		targetDeployment = deployments[1] // Second most recent
	}

	correlationID := uuid.New().String()
	rollbackDeploymentID := uuid.New().String()

	// Create rollback deployment
	tx, err := h.Client.Tx(ctx)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to start transaction", "INTERNAL_ERROR")
		return
	}
	// Create new deployment marked as rollback
	_, err = tx.Deployment.Create().
		SetID(rollbackDeploymentID).
		SetAppID(req.AppID).
		SetTenantID(viewer.TenantID).
		SetAction("rollback").
		SetImage(targetDeployment.Image).
		SetStatus("pending").
		Save(ctx)
	if err != nil {
		_ = tx.Rollback()
		h.writeError(w, http.StatusInternalServerError, "failed to create deployment", "INTERNAL_ERROR")
		return
	}

	// Write evidence event
	_, err = tx.EvidenceEvent.Create().
		SetID(uuid.New().String()).
		SetTenantID(viewer.TenantID).
		SetActorSubject(viewer.Subject).
		SetAction("app.rollback").
		SetResourceType("app").
		SetResourceID(req.AppID).
		SetCorrelationID(correlationID).
		SetConfigDiff(map[string]any{
			"fromDeployment": targetDeployment.ID,
			"toDeployment":   rollbackDeploymentID,
		}).
		SetPayload(map[string]any{
			"appId": req.AppID,
		}).
		Save(ctx)
	if err != nil {
		_ = tx.Rollback()
		h.writeError(w, http.StatusInternalServerError, "failed to create evidence event", "INTERNAL_ERROR")
		return
	}

	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to commit transaction", "INTERNAL_ERROR")
		return
	}

	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "failed to create rollback", "INTERNAL_ERROR")
		return
	}

	// Get app info for response
	appEnt, err := h.Client.App.Get(ctx, req.AppID)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "internal error", "INTERNAL_ERROR")
		return
	}

	resp := RollbackResponse{
		App: AppInfo{
			ID:     appEnt.ID,
			Name:   appEnt.Name,
			Slug:   appEnt.Slug,
			Status: "rolling_back",
			Image:  targetDeployment.Image,
			Port:   appEnt.Port,
		},
		DeploymentID:  rollbackDeploymentID,
		CorrelationID: correlationID,
	}
	h.writeJSON(w, http.StatusOK, resp)
}

// Helper functions

func (h *ActivationHandlers) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *ActivationHandlers) writeError(w http.ResponseWriter, status int, message, code string) {
	if status == 0 {
		// Determine status from code
		switch code {
		case "UNAUTHORIZED":
			status = http.StatusUnauthorized
		case "FORBIDDEN", "CSRF_INVALID":
			status = http.StatusForbidden
		case "VALIDATION_FAILED", "INVALID_TOKEN", "TOKEN_EXPIRED":
			status = http.StatusBadRequest
		case "EMAIL_EXISTS", "NAME_CONFLICT":
			status = http.StatusConflict
		case "IMAGE_PULL_FAILED":
			status = 422
		case "QUOTA_EXCEEDED":
			status = 429
		case "NOT_FOUND":
			status = http.StatusNotFound
		case "INVALID_STATE", "NO_PREVIOUS_DEPLOYMENT":
			status = http.StatusBadRequest
		case "SETUP_CLOSED":
			status = http.StatusForbidden
		default:
			status = http.StatusInternalServerError
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ErrorResponse{Error: message, Code: code})
}

func (h *ActivationHandlers) writeEvidence(ctx context.Context, actorSubject, action, resourceType, resourceID, correlationID string, configDiff, payload map[string]any) {
	if h.Client == nil {
		return
	}
	viewer, ok := auth.ViewerFromContext(ctx)
	tenantID := ""
	if ok {
		tenantID = viewer.TenantID
	}
	if tenantID == "" {
		return
	}
	_, _ = h.Client.EvidenceEvent.Create().
		SetID(uuid.New().String()).
		SetTenantID(tenantID).
		SetActorSubject(actorSubject).
		SetAction(action).
		SetResourceType(resourceType).
		SetResourceID(resourceID).
		SetCorrelationID(correlationID).
		SetConfigDiff(configDiff).
		SetPayload(payload).
		Save(ctx)
}

func isValidDNSLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		if r >= 'A' && r <= 'Z' {
			continue
		}
		return false
	}
	if s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	return true
}

func init() {
	SetActivationRoutesBuilder(func(deps ActivationDeps) []Route {
		h := NewActivationHandlers(deps)
		return h.Routes()
	})
}
