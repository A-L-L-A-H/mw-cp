package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds all typed runtime configuration for mw-cp v2.1.
// No hidden global defaults or hardcoded credentials are permitted.
type Config struct {
	// Server
	Addr            string
	ShutdownTimeout time.Duration

	// Data layer (CGO-free: modernc.org/sqlite or pgx/v5/stdlib)
	// Preserves MW_CONTROL_PLANE_DB_PATH as primary env var (with MW_DB_PATH alias).
	DBDialect   string // "sqlite" or "postgres"
	DBPath      string
	PostgresDSN string
	Stateless   bool // MW_CONTROL_PLANE_STATELESS=true -> injects StatelessStore on worker nodes

	// Auth & Identity (mw-rid OIDC + sessions)
	RIDIssuer        string
	RIDJWKSURL       string
	SessionSecret    string // MW_SESSION_SECRET (replaces sessionSigningKey(adminToken))
	AllowLegacyToken bool   // MW_ALLOW_LEGACY_TOKEN=1 (deprecated compatibility shim)
	LegacyAdminToken string // MW_ADMIN_TOKEN (only honored when AllowLegacyToken is true)

	// Caddy & Network
	CaddyAdminURL  string // e.g., http://caddy:2019 (mw-control network only)
	CaddyContainer string // e.g., mw-caddy
	CaddyAskToken  string // MW_CADDY_ASK_TOKEN for /paas/caddy/ask/{token}
	ControlSubnet  string // CIDR allowed to call internal endpoints (e.g., mw-control)

	// Docker execution
	DockerHost string // e.g., tcp://docker-socket-proxy:2375

	// Feature flags (v2.1 activation). All default off.
	EnableV21Activation bool // MW_ENABLE_V21_ACTIVATION - master switch
	EnableDynamicCaddy  bool // MW_ENABLE_DYNAMIC_CADDY
	EnableMWUIEmbedded  bool // MW_ENABLE_MWUI_EMBEDDED
	LegacyUIFallback    bool // MW_LEGACY_UI_FALLBACK
}

// ActivationFlags holds the three feature flags for v2.1 activation.
// Mirrors the controlplane.ActivationFlags for use in config validation.
type ActivationFlags struct {
	V21Enabled          bool
	DynamicCaddyEnabled bool
	MWUIEmbeddedEnabled bool
}

func (c Config) activationFlags() ActivationFlags {
	return ActivationFlags{
		V21Enabled:          c.EnableV21Activation,
		DynamicCaddyEnabled: c.EnableDynamicCaddy,
		MWUIEmbeddedEnabled: c.EnableMWUIEmbedded,
	}
}

// Load parses configuration from environment variables with explicit validation.
// TODO(phase-1): Add CLI flag overrides and optional config file loading.
func Load() (Config, error) {
	cfg := Config{
		Addr:             envOrDefault("MW_CONTROL_PLANE_ADDR", "0.0.0.0:4440"),
		ShutdownTimeout:  15 * time.Second,
		DBDialect:        strings.ToLower(envOrDefault("MW_DB_DIALECT", "sqlite")),
		DBPath:           firstEnv("MW_CONTROL_PLANE_DB_PATH", "MW_DB_PATH", "/data/control-plane.db"),
		PostgresDSN:      strings.TrimSpace(os.Getenv("MW_POSTGRES_DSN")),
		Stateless:        envBool("MW_CONTROL_PLANE_STATELESS"),
		RIDIssuer:        strings.TrimSpace(os.Getenv("MW_RID_ISSUER")),
		RIDJWKSURL:       strings.TrimSpace(os.Getenv("MW_RID_JWKS_URL")),
		SessionSecret:    strings.TrimSpace(os.Getenv("MW_SESSION_SECRET")),
		AllowLegacyToken: envBool("MW_ALLOW_LEGACY_TOKEN"),
		LegacyAdminToken: strings.TrimSpace(os.Getenv("MW_ADMIN_TOKEN")),
		CaddyAdminURL:    envOrDefault("MW_PAAS_CADDY_ADMIN", "http://caddy:2019"),
		CaddyContainer:   envOrDefault("MW_PAAS_CADDY_CONTAINER", "mw-caddy"),
		CaddyAskToken:    strings.TrimSpace(os.Getenv("MW_CADDY_ASK_TOKEN")),
		ControlSubnet:    strings.TrimSpace(os.Getenv("MW_CONTROL_SUBNET")),
		DockerHost:       strings.TrimSpace(os.Getenv("DOCKER_HOST")),

		EnableV21Activation: envFlag("MW_ENABLE_V21_ACTIVATION"),
		EnableDynamicCaddy:  envFlag("MW_ENABLE_DYNAMIC_CADDY"),
		EnableMWUIEmbedded:  envFlag("MW_ENABLE_MWUI_EMBEDDED"),
		LegacyUIFallback:    envFlag("MW_LEGACY_UI_FALLBACK"),
	}

	// Precedence rule (contract §1): the master switch wins. When v2.1 is off,
	// every dependent feature is off regardless of its own flag value.
	if !cfg.EnableV21Activation {
		cfg.EnableDynamicCaddy = false
		cfg.EnableMWUIEmbedded = false
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks invariants required for safe startup.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Addr) == "" {
		return fmt.Errorf("MW_CONTROL_PLANE_ADDR must not be empty")
	}
	if !c.Stateless {
		switch c.DBDialect {
		case "sqlite":
			if strings.TrimSpace(c.DBPath) == "" {
				return fmt.Errorf("MW_CONTROL_PLANE_DB_PATH must not be empty for sqlite dialect")
			}
		case "postgres":
			if strings.TrimSpace(c.PostgresDSN) == "" {
				return fmt.Errorf("MW_POSTGRES_DSN must not be empty for postgres dialect")
			}
		default:
			return fmt.Errorf("unsupported MW_DB_DIALECT %q (want sqlite or postgres)", c.DBDialect)
		}
	}
	// Feature-flag invariant: dependent features cannot be on without the master switch.
	// Load() already zeroes these when the master is off; this guards direct Config construction.
	if !c.EnableV21Activation && (c.EnableDynamicCaddy || c.EnableMWUIEmbedded) {
		return fmt.Errorf("MW_ENABLE_DYNAMIC_CADDY / MW_ENABLE_MWUI_EMBEDDED require MW_ENABLE_V21_ACTIVATION=on")
	}
	// v2.1 activation requires a dedicated session signing key of at least 32 bytes.
	// SessionManager.Issue/Verify fail with "session signing key must be at least 32 bytes".
	// Validate here so setup never commits an owner if session issuance cannot succeed.
	if c.EnableV21Activation && len(c.SessionSecret) < 32 {
		return fmt.Errorf("MW_SESSION_SECRET must be at least 32 bytes when MW_ENABLE_V21_ACTIVATION=on")
	}
	return nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func firstEnv(primary, alias, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(primary)); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv(alias)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	return err == nil && b
}

// envFlag accepts the documented on/off spellings as well as ParseBool forms.
func envFlag(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "on", "1", "true", "yes":
		return true
	default:
		return false
	}
}
