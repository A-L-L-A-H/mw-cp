package auth

import (
	"context"
	"time"
)

const (
	// SetupTokenTTL enforces the 10-minute single-use window for first-run onboarding.
	SetupTokenTTL = 10 * time.Minute
)

// SetupInput holds the payload shared by both Web (/setup) and CLI (`mw-cp setup`).
type SetupInput struct {
	Token      string
	Name       string
	Email      string
	RIDSubject string // Preferred OIDC identity binding
	Password   string // Optional Argon2id break-glass fallback only when OIDC is not configured
}

// SetupService manages first-run super-user onboarding with zero default passwords.
// TODO(phase-1): Implement against Ent Store:
//   - GenerateToken: only when paas_ui_users == 0; stores SHA-256 hash + 10m TTL.
//   - RegenerateToken: backs `mw-cp setup token --regenerate` (CLI-only, fails if users > 0).
//   - CompleteSetup: single transaction validating constant-time token hash + zero-user guard,
//     burning setup_tokens row, creating owner bound to rid_subject, and writing an evidence event.
type SetupService interface {
	NeedsSetup(ctx context.Context) (bool, error)
	GenerateToken(ctx context.Context) (rawToken string, expiresAt time.Time, err error)
	RegenerateToken(ctx context.Context) (rawToken string, expiresAt time.Time, err error)
	CompleteSetup(ctx context.Context, in SetupInput) (Viewer, error)
}
