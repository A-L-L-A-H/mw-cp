// Package addon provides the public SDK for MoonWitness PaaS addons.
// All addons (both built-in Go addons and dynamic signed manifest addons)
// adhere to the Addon lifecycle interface defined in this package.
// Dynamic .so plugins are explicitly forbidden for security and CGO-free portability.
package addon

import (
	"context"
	"time"
)

// Addon defines the standard lifecycle contract for mw-cp addons.
// Every capability—whether built-in infrastructure or declarative dynamic pack—
// executes through this predictable lifecycle.
type Addon interface {
	// ID returns the unique machine identifier for the addon (e.g. "postgres", "clinic-erp").
	ID() string

	// Name returns the human-readable display name.
	Name() string

	// Version returns the semantic version string of the addon (e.g. "1.0.0").
	Version() string

	// Manifest returns the underlying declarative manifest if this is a dynamic addon,
	// or a synthesized Manifest if built-in.
	Manifest() *Manifest

	// Validate checks prerequisite dependencies, environment configurations, and resource constraints.
	Validate(ctx context.Context, config map[string]string) (*ValidationResult, error)

	// Install provisions initial configurations, sets up required resources, and registers runtime endpoints.
	Install(ctx context.Context, config map[string]string) error

	// Upgrade executes a two-phase rolling migration with automated health gate validation and rollback trigger.
	Upgrade(ctx context.Context, fromVersion string, toVersion string, config map[string]string) error

	// Rollback restores previous state, configuration, and migrations upon upgrade failure or operator command.
	Rollback(ctx context.Context, toVersion string, config map[string]string) error

	// Uninstall tears down addon resources. When purge is true, all persistent volumes and data are deleted.
	Uninstall(ctx context.Context, purge bool) error

	// Health evaluates runtime liveness and readiness of the addon.
	Health(ctx context.Context) (*HealthStatus, error)
}

// EntSchemaProvider is an optional interface implemented by Go addons that contribute
// schemas or privacy policies into the central Ent ORM data layer.
type EntSchemaProvider interface {
	// EntSchemas returns schema descriptors or entities to register with the Ent client.
	EntSchemas() []any
}

// ValidationResult represents the output of an Addon.Validate call.
type ValidationResult struct {
	Valid    bool     `json:"valid"`
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// HealthStatus conveys real-time health information for an addon.
type HealthStatus struct {
	Healthy   bool           `json:"healthy"`
	Status    string         `json:"status"` // "healthy", "degraded", "failing", "unknown"
	Message   string         `json:"message,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
	Timestamp time.Time      `json:"timestamp"`
}
