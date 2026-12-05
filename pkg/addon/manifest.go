package addon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Canonical v1 constants.
const (
	ManifestAPIVersion = "mw-cp.io/v1"
	ManifestKind       = "Addon"
)

// Manifest represents the v1 declarative addon manifest specification.
// It encodes marketplace monetization, route ingress, runtime env configuration,
// versioned migrations, health check gates, and UI panel extension points.
type Manifest struct {
	APIVersion       string            `json:"apiVersion" yaml:"apiVersion"`
	Kind             string            `json:"kind" yaml:"kind"`
	Metadata         Metadata          `json:"metadata" yaml:"metadata"`
	Price            float64           `json:"price" yaml:"price"`
	BillingDimension string            `json:"billing_dimension" yaml:"billing_dimension"` // e.g., "per_month", "per_user", "flat", "usage"
	RequiresPlan     string            `json:"requires_plan" yaml:"requires_plan"`         // e.g., "free", "starter", "pro", "business", "enterprise"
	RevenueShare     float64           `json:"revenue_share" yaml:"revenue_share"`         // partner share ratio, e.g. 0.70 for 70%
	Routes           []RouteRule       `json:"routes,omitempty" yaml:"routes,omitempty"`
	Env              []EnvVar          `json:"env,omitempty" yaml:"env,omitempty"`
	Migrations       *MigrationSpec    `json:"migrations,omitempty" yaml:"migrations,omitempty"`
	HealthChecks     []HealthCheckSpec `json:"health_checks,omitempty" yaml:"health_checks,omitempty"`
	UIPanel          *UIPanelSpec      `json:"ui_panel,omitempty" yaml:"ui_panel,omitempty"`

	// Cryptographic verification fields
	Digest    string `json:"digest,omitempty" yaml:"digest,omitempty"`         // SHA-256 hex digest of canonical manifest
	Signature string `json:"signature,omitempty" yaml:"signature,omitempty"`   // ed25519 signature in hex or base64
	PublicKey string `json:"public_key,omitempty" yaml:"public_key,omitempty"` // Optional ed25519 public key (hex or base64)
}

// Metadata encapsulates the descriptive identity and catalog attributes.
type Metadata struct {
	ID          string            `json:"id" yaml:"id"`
	Name        string            `json:"name" yaml:"name"`
	Version     string            `json:"version" yaml:"version"`
	DisplayName string            `json:"display_name,omitempty" yaml:"display_name,omitempty"`
	Description string            `json:"description,omitempty" yaml:"description,omitempty"`
	Author      string            `json:"author,omitempty" yaml:"author,omitempty"`
	License     string            `json:"license,omitempty" yaml:"license,omitempty"`
	Homepage    string            `json:"homepage,omitempty" yaml:"homepage,omitempty"`
	Category    string            `json:"category,omitempty" yaml:"category,omitempty"`
	Icon        string            `json:"icon,omitempty" yaml:"icon,omitempty"`
	Labels      map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
}

// RouteRule configures dynamic reverse proxy and ingress routing through Caddy.
type RouteRule struct {
	Path        string `json:"path" yaml:"path"`
	TargetPort  int    `json:"target_port" yaml:"target_port"`
	StripPrefix bool   `json:"strip_prefix,omitempty" yaml:"strip_prefix,omitempty"`
	AuthClass   string `json:"auth_class,omitempty" yaml:"auth_class,omitempty"` // "public", "authenticated", "privileged", "rid_tenant"
}

// EnvVar specifies an environment parameter required or accepted by the addon runtime.
type EnvVar struct {
	Name        string `json:"name" yaml:"name"`
	Label       string `json:"label,omitempty" yaml:"label,omitempty"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	Default     string `json:"default,omitempty" yaml:"default,omitempty"`
	Required    bool   `json:"required,omitempty" yaml:"required,omitempty"`
	Secret      bool   `json:"secret,omitempty" yaml:"secret,omitempty"`
}

// MigrationSpec declares database migration requirements.
type MigrationSpec struct {
	Engine  string   `json:"engine" yaml:"engine"`                       // e.g., "atlas", "sql"
	Path    string   `json:"path" yaml:"path"`                           // Path to migration directory or scripts
	Version string   `json:"version,omitempty" yaml:"version,omitempty"` // Target version
	Scripts []string `json:"scripts,omitempty" yaml:"scripts,omitempty"` // Specific SQL script files
}

// HealthCheckSpec specifies container probe requirements.
type HealthCheckSpec struct {
	Type     string `json:"type" yaml:"type"`                             // "http", "tcp", "exec"
	Path     string `json:"path,omitempty" yaml:"path,omitempty"`         // HTTP check path
	Port     int    `json:"port,omitempty" yaml:"port,omitempty"`         // Probe target port
	Command  string `json:"command,omitempty" yaml:"command,omitempty"`   // Exec probe command
	Interval string `json:"interval,omitempty" yaml:"interval,omitempty"` // e.g., "10s"
	Timeout  string `json:"timeout,omitempty" yaml:"timeout,omitempty"`   // e.g., "3s"
	Retries  int    `json:"retries,omitempty" yaml:"retries,omitempty"`
}

// UIPanelSpec specifies front-end dashboard extensions embedded into MoonWitness PaaS.
type UIPanelSpec struct {
	Title        string `json:"title" yaml:"title"`
	Entrypoint   string `json:"entrypoint" yaml:"entrypoint"`                           // HTML / templ / iframe URL or asset
	Icon         string `json:"icon,omitempty" yaml:"icon,omitempty"`                   // Icon identifier
	Route        string `json:"route" yaml:"route"`                                     // UI navigation path
	RoleRequired string `json:"role_required,omitempty" yaml:"role_required,omitempty"` // RBAC role gate
}

// CanonicalBytes returns the deterministic JSON representation of the manifest
// with Digest, Signature, and PublicKey stripped out.
// This is the payload hashed by SHA-256 and signed with ed25519.
func (m *Manifest) CanonicalBytes() ([]byte, error) {
	clone := *m
	clone.Digest = ""
	clone.Signature = ""
	clone.PublicKey = ""

	return json.Marshal(clone)
}

// CalculateDigest computes the SHA-256 hex digest of the canonical manifest content.
func (m *Manifest) CalculateDigest() (string, error) {
	canonical, err := m.CanonicalBytes()
	if err != nil {
		return "", fmt.Errorf("canonical bytes serialization: %w", err)
	}
	hash := sha256.Sum256(canonical)
	return hex.EncodeToString(hash[:]), nil
}

// ValidateBasic verifies that the manifest contains all mandatory structural elements.
func (m *Manifest) ValidateBasic() error {
	if m.APIVersion != ManifestAPIVersion {
		return fmt.Errorf("unsupported apiVersion %q (expected %q)", m.APIVersion, ManifestAPIVersion)
	}
	if m.Kind != ManifestKind {
		return fmt.Errorf("unsupported kind %q (expected %q)", m.Kind, ManifestKind)
	}
	if strings.TrimSpace(m.Metadata.ID) == "" {
		return fmt.Errorf("metadata.id is required")
	}
	if strings.TrimSpace(m.Metadata.Name) == "" {
		return fmt.Errorf("metadata.name is required")
	}
	if strings.TrimSpace(m.Metadata.Version) == "" {
		return fmt.Errorf("metadata.version is required")
	}
	if m.Price < 0 {
		return fmt.Errorf("price cannot be negative (got %f)", m.Price)
	}
	if m.RevenueShare < 0 || m.RevenueShare > 1.0 {
		return fmt.Errorf("revenue_share must be between 0.0 and 1.0 (got %f)", m.RevenueShare)
	}
	return nil
}
