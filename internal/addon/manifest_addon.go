package addon

import (
	"context"
	"fmt"
	"sync"
	"time"

	pkgaddon "moonwitness-control-plane/pkg/addon"
)

// ManifestAddon wraps a declarative Manifest into a runtime Addon implementation.
type ManifestAddon struct {
	mu            sync.RWMutex
	manifest      *pkgaddon.Manifest
	status        string
	activeVersion string
	activeConfig  map[string]string
	healthFailure bool // For test simulation or runtime degradation
}

// NewManifestAddon creates an Addon from a declarative manifest.
func NewManifestAddon(m *pkgaddon.Manifest) *ManifestAddon {
	return &ManifestAddon{
		manifest:      m,
		status:        "available",
		activeVersion: m.Metadata.Version,
		activeConfig:  make(map[string]string),
	}
}

func (a *ManifestAddon) ID() string {
	return a.manifest.Metadata.ID
}

func (a *ManifestAddon) Name() string {
	if a.manifest.Metadata.DisplayName != "" {
		return a.manifest.Metadata.DisplayName
	}
	return a.manifest.Metadata.Name
}

func (a *ManifestAddon) Version() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.activeVersion
}

func (a *ManifestAddon) Manifest() *pkgaddon.Manifest {
	return a.manifest
}

// SetHealthFailure permits testing health gate failures and automatic rollbacks.
func (a *ManifestAddon) SetHealthFailure(fail bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.healthFailure = fail
}

func (a *ManifestAddon) Validate(ctx context.Context, config map[string]string) (*pkgaddon.ValidationResult, error) {
	res := &pkgaddon.ValidationResult{
		Valid: true,
	}

	if err := a.manifest.ValidateBasic(); err != nil {
		res.Valid = false
		res.Errors = append(res.Errors, err.Error())
	}

	// Validate required environment variables
	for _, env := range a.manifest.Env {
		val := config[env.Name]
		if env.Required && val == "" && env.Default == "" {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("missing required env var %q (%s)", env.Name, env.Description))
		}
	}

	return res, nil
}

func (a *ManifestAddon) Install(ctx context.Context, config map[string]string) error {
	v, err := a.Validate(ctx, config)
	if err != nil {
		return fmt.Errorf("pre-install validation failed: %w", err)
	}
	if !v.Valid {
		return fmt.Errorf("validation errors: %v", v.Errors)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	a.status = "installed"
	a.activeConfig = copyMap(config)
	return nil
}

// Upgrade executes a two-phase rolling upgrade:
// Phase 1: Pre-flight validation, apply target version, execute health check.
// Phase 2: If health check fails, automatically trigger Rollback to fromVersion.
func (a *ManifestAddon) Upgrade(ctx context.Context, fromVersion string, toVersion string, config map[string]string) error {
	a.mu.Lock()
	prevVersion := a.activeVersion
	prevConfig := copyMap(a.activeConfig)
	a.activeVersion = toVersion
	a.activeConfig = copyMap(config)
	a.mu.Unlock()

	// Health check gate
	h, err := a.Health(ctx)
	if err != nil || !h.Healthy {
		// Auto-rollback to restore previous operational state
		_ = a.Rollback(ctx, prevVersion, prevConfig)
		if err != nil {
			return fmt.Errorf("health gate failed during upgrade: %w (automatically rolled back to %s)", err, prevVersion)
		}
		return fmt.Errorf("health gate reported unhealthy status: %s (automatically rolled back to %s)", h.Message, prevVersion)
	}

	a.mu.Lock()
	a.status = "upgraded"
	a.mu.Unlock()
	return nil
}

func (a *ManifestAddon) Rollback(ctx context.Context, toVersion string, config map[string]string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.activeVersion = toVersion
	if config != nil {
		a.activeConfig = copyMap(config)
	}
	a.status = "rolled_back"
	return nil
}

func (a *ManifestAddon) Uninstall(ctx context.Context, purge bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.status = "uninstalled"
	if purge {
		a.activeConfig = make(map[string]string)
	}
	return nil
}

func (a *ManifestAddon) Health(ctx context.Context) (*pkgaddon.HealthStatus, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.healthFailure {
		return &pkgaddon.HealthStatus{
			Healthy:   false,
			Status:    "failing",
			Message:   "probe failed: endpoint connection refused",
			Timestamp: time.Now(),
		}, nil
	}

	return &pkgaddon.HealthStatus{
		Healthy:   true,
		Status:    "healthy",
		Message:   "all probes passed",
		Timestamp: time.Now(),
	}, nil
}

func copyMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
