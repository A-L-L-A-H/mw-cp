package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// setupTokenStore is the minimal persistence contract for the setup token
// service. Implemented by the Ent-backed Store in phase 1+; kept narrow so
// the security-critical logic can be unit tested with sqlmock-like fakes.
type setupTokenStore interface {
	CountUsers(ctx context.Context) (int, error)
	InsertSetupToken(ctx context.Context, hash string, expiresAt time.Time) error
	ConsumeSetupToken(ctx context.Context, hash string) (bool, error)
	DeleteSetupTokens(ctx context.Context) error
	InsertOwner(ctx context.Context, name, email, subject, passwordHash, salt string) error
	CompleteFirstOwner(ctx context.Context, in SetupInput) (Viewer, error)
}

// sqlSetupTokenStore implements setupTokenStore on a *sql.DB, using the
// existing paas_ui_users table and a new setup_tokens table.
type sqlSetupTokenStore struct{ db *sql.DB }

func (s *sqlSetupTokenStore) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM paas_ui_users`).Scan(&n)
	return n, err
}

func (s *sqlSetupTokenStore) InsertSetupToken(ctx context.Context, hash string, expiresAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO setup_tokens (id, token_hash, expires_at, used_at, created_at) VALUES (?, ?, ?, NULL, ?)`, hash, hash, expiresAt.UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339))
	return err
}

func (s *sqlSetupTokenStore) ConsumeSetupToken(ctx context.Context, hash string) (bool, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `UPDATE setup_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`, now, hash, now)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *sqlSetupTokenStore) DeleteSetupTokens(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM setup_tokens`)
	return err
}

func (s *sqlSetupTokenStore) InsertOwner(ctx context.Context, name, email, subject, passwordHash, salt string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO paas_ui_users (name, email, password_hash, salt, role, rid_subject, created_at) VALUES (?, ?, ?, ?, 'owner', ?, ?)`, name, email, passwordHash, salt, subject, time.Now().UTC().Format(time.RFC3339))
	return err
}

const (
	setupPasswordIterations = 100000
	setupPasswordSaltBytes  = 16
	setupPasswordKeyBytes   = 32
	setupPasswordHashBytes  = 32
)

func setupPBKDF2HMACSHA256(password, salt []byte, iterations, keyLen int) []byte {
	prf := func(key, data []byte) []byte {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(data)
		return mac.Sum(nil)
	}
	numBlocks := (keyLen + sha256.Size - 1) / sha256.Size
	dk := make([]byte, 0, numBlocks*sha256.Size)
	for block := 1; block <= numBlocks; block++ {
		blockData := []byte{byte(block >> 24), byte(block >> 16), byte(block >> 8), byte(block)}
		in := make([]byte, 0, len(salt)+len(blockData))
		in = append(in, salt...)
		in = append(in, blockData...)
		u := prf(password, in)
		t := append([]byte(nil), u...)
		for i := 2; i <= iterations; i++ {
			u = prf(password, u)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func hashSetupPassword(password string) (hashHex, saltHex string, err error) {
	salt := make([]byte, setupPasswordSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", "", err
	}
	derived := setupPBKDF2HMACSHA256([]byte(password), salt, setupPasswordIterations, setupPasswordHashBytes)
	return hex.EncodeToString(derived), hex.EncodeToString(salt), nil
}

func verifyOwnerPassword(password, expectedHashHex, saltHex string) bool {
	salt, err := hex.DecodeString(saltHex)
	if err != nil || len(salt) == 0 || expectedHashHex == "" {
		return false
	}
	expected, err := hex.DecodeString(expectedHashHex)
	if err != nil || len(expected) == 0 {
		return false
	}
	got := setupPBKDF2HMACSHA256([]byte(password), salt, setupPasswordIterations, len(expected))
	return subtle.ConstantTimeCompare(got, expected) == 1
}

// loginOwner resolves an owner by email and verifies the stored PBKDF2 credential.
// RID-only owners have empty credential fields and cannot use password login.
func LoginOwner(ctx context.Context, db *sql.DB, email, password string) (Viewer, error) {
	if db == nil || strings.TrimSpace(email) == "" || password == "" {
		return Viewer{}, errors.New("invalid credentials")
	}
	var name, passwordHash, salt, role, tenantID, subject, ridSubject string
	err := db.QueryRowContext(ctx, `SELECT name, password_hash, salt, role, tenant_id, subject, rid_subject FROM paas_ui_users WHERE email = ?`, strings.ToLower(strings.TrimSpace(email))).
		Scan(&name, &passwordHash, &salt, &role, &tenantID, &subject, &ridSubject)
	if err != nil || !verifyOwnerPassword(password, passwordHash, salt) {
		return Viewer{}, errors.New("invalid credentials")
	}
	if tenantID == "" {
		return Viewer{}, errors.New("owner has no tenant mapping")
	}
	return Viewer{
		Subject:   firstNonEmpty(ridSubject, subject, name, email),
		TenantID:  tenantID,
		Role:      role,
		AuthClass: AccessWebSession,
	}, nil
}

func verifySetupPassword(password, expectedHashHex, saltHex string) bool {
	salt, err := hex.DecodeString(saltHex)
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := hex.DecodeString(expectedHashHex)
	if err != nil || len(expected) == 0 {
		return false
	}
	got := setupPBKDF2HMACSHA256([]byte(password), salt, setupPasswordIterations, len(expected))
	return subtle.ConstantTimeCompare(got, expected) == 1
}

const SQLSetupTokenDDL = `
CREATE TABLE IF NOT EXISTS paas_ui_users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'owner',
  tenant_id TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  rid_subject TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS setup_tokens (
  id TEXT PRIMARY KEY,
  token_hash TEXT UNIQUE NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT UNIQUE NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
`

// SQLOwnerRIDColumnDDL is best-effort migration for existing installs.
const SQLOwnerRIDColumnDDL = `
ALTER TABLE paas_ui_users ADD COLUMN rid_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE paas_ui_users ADD COLUMN tenant_id TEXT NOT NULL DEFAULT '';
ALTER TABLE paas_ui_users ADD COLUMN subject TEXT NOT NULL DEFAULT '';
`

// sqlSetupService is a concrete SetupService backed by database/sql.
type sqlSetupService struct{ store setupTokenStore }

// NewSQLSetupService builds a SetupService on an existing DB pool.
func NewSQLSetupService(db *sql.DB) (SetupService, error) {
	if _, err := db.Exec(SQLSetupTokenDDL); err != nil {
		return nil, fmt.Errorf("setup token schema: %w", err)
	}
	_, _ = db.Exec(SQLOwnerRIDColumnDDL) // ignore duplicate-column on existing installs
	return &sqlSetupService{store: &sqlSetupTokenStore{db: db}}, nil
}

// NeedsSetup returns true while no owner user exists.
func (s *sqlSetupService) NeedsSetup(ctx context.Context) (bool, error) {
	n, err := s.store.CountUsers(ctx)
	return n == 0, err
}

// GenerateToken mints a 10-minute token only when users == 0.
func (s *sqlSetupService) GenerateToken(ctx context.Context) (string, time.Time, error) {
	n, err := s.store.CountUsers(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	if n > 0 {
		return "", time.Time{}, errors.New("setup is closed: owner already exists")
	}
	raw, err := GenerateRawSetupToken()
	if err != nil {
		return "", time.Time{}, err
	}
	expires := time.Now().UTC().Add(SetupTokenTTL)
	if err := s.store.InsertSetupToken(ctx, HashSetupToken(raw), expires); err != nil {
		return "", time.Time{}, fmt.Errorf("persist setup token: %w", err)
	}
	return raw, expires, nil
}

// RegenerateToken deletes outstanding tokens and mints a fresh one; still guarded by users == 0.
func (s *sqlSetupService) RegenerateToken(ctx context.Context) (string, time.Time, error) {
	n, err := s.store.CountUsers(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	if n > 0 {
		return "", time.Time{}, errors.New("setup is closed: owner already exists")
	}
	if err := s.store.DeleteSetupTokens(ctx); err != nil {
		return "", time.Time{}, err
	}
	return s.GenerateToken(ctx)
}

// CompleteFirstOwner performs the SQLite-compatible atomic first-owner setup.
// BEGIN IMMEDIATE serializes writers before the zero-owner and token checks.
func (s *sqlSetupTokenStore) CompleteFirstOwner(ctx context.Context, in SetupInput) (Viewer, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return Viewer{}, err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return Viewer{}, err
	}
	rolledBack := false
	rollback := func() {
		if !rolledBack {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
			rolledBack = true
		}
	}
	defer rollback()

	var count int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM paas_ui_users`).Scan(&count); err != nil {
		return Viewer{}, err
	}
	if count > 0 {
		return Viewer{}, errors.New("setup is closed: owner already exists")
	}

	now := time.Now().UTC().Format(time.RFC3339)
	res, err := conn.ExecContext(ctx, `UPDATE setup_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`, now, HashSetupToken(in.Token), now)
	if err != nil {
		return Viewer{}, err
	}
	consumed, err := res.RowsAffected()
	if err != nil {
		return Viewer{}, err
	}
	if consumed != 1 {
		return Viewer{}, errors.New("invalid, expired or already used setup token")
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "Owner"
	}
	passwordHash, salt := "", ""
	if in.Password != "" {
		passwordHash, salt, err = hashSetupPassword(in.Password)
		if err != nil {
			return Viewer{}, fmt.Errorf("hash setup password: %w", err)
		}
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	tenantID := defaultSetupTenantID
	if tenantID == "" {
		return Viewer{}, errors.New("setup requires a valid tenant identity")
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO tenants (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`, tenantID, name, tenantID, now, now); err != nil {
		return Viewer{}, fmt.Errorf("create owner tenant: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO paas_ui_users (name, email, password_hash, salt, role, tenant_id, rid_subject, created_at) VALUES (?, ?, ?, ?, 'owner', ?, ?, ?)`, name, email, passwordHash, salt, tenantID, in.RIDSubject, now); err != nil {
		return Viewer{}, fmt.Errorf("create owner: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return Viewer{}, err
	}
	rolledBack = true
	return Viewer{Subject: firstNonEmpty(in.RIDSubject, email), TenantID: tenantID, Role: "owner", AuthClass: AccessSetup}, nil
}

// CompleteSetup validates input and delegates to the atomic first-owner transaction.
func (s *sqlSetupService) CompleteSetup(ctx context.Context, in SetupInput) (Viewer, error) {
	if in.Token == "" || in.Email == "" {
		return Viewer{}, errors.New("token and email are required")
	}
	return s.store.CompleteFirstOwner(ctx, in)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

const defaultSetupTenantID = "default"

// normalizeSetupTenantSlug validates an explicit tenant slug candidate.
func normalizeSetupTenantSlug(candidate string) string {
	candidate = strings.ToLower(strings.TrimSpace(candidate))
	if candidate == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range candidate {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			_, _ = b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return ""
	}
	return out
}
