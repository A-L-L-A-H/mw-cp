package auth

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func openSetupTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared&_txlock=immediate&_busy_timeout=5000", strings.ReplaceAll(t.Name(), "/", "_"))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(SQLSetupTokenDDL); err != nil {
		t.Fatalf("setup ddl: %v", err)
	}
	return db
}

func seedSetupToken(t *testing.T, db *sql.DB) string {
	t.Helper()
	raw, err := GenerateRawSetupToken()
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	if err := (&sqlSetupTokenStore{db: db}).InsertSetupToken(context.Background(), HashSetupToken(raw), time.Now().UTC().Add(SetupTokenTTL)); err != nil {
		t.Fatalf("seed token: %v", err)
	}
	return raw
}

func readOwnerCredential(t *testing.T, db *sql.DB) (hash, salt string) {
	t.Helper()
	if err := db.QueryRow(`SELECT password_hash, salt FROM paas_ui_users LIMIT 1`).Scan(&hash, &salt); err != nil {
		t.Fatalf("read owner credential: %v", err)
	}
	return hash, salt
}

func countSetupRows(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("count %q: %v", query, err)
	}
	return n
}

func TestSetupPasswordHashMatchesRepoFormat(t *testing.T) {
	password := "break-glass-password"
	hash, salt, err := hashSetupPassword(password)
	if err != nil {
		t.Fatalf("hash setup password: %v", err)
	}
	if hash == password || strings.Contains(hash, password) || salt == "" {
		t.Fatalf("password leaked into stored fields: hash=%q salt=%q", hash, salt)
	}
	decodedHash, err := hex.DecodeString(hash)
	if err != nil || len(decodedHash) != setupPasswordHashBytes {
		t.Fatalf("hash bytes = %x err=%v", decodedHash, err)
	}
	decodedSalt, err := hex.DecodeString(salt)
	if err != nil || len(decodedSalt) != setupPasswordSaltBytes {
		t.Fatalf("salt bytes = %x err=%v", decodedSalt, err)
	}
	if !verifySetupPassword(password, hash, salt) {
		t.Fatal("correct password did not verify")
	}
	if verifySetupPassword("wrong-password", hash, salt) {
		t.Fatal("wrong password verified")
	}
	if verifySetupPassword(password, password, "") {
		t.Fatal("plaintext password verified as a stored hash")
	}
}

func TestCompleteSetupHashesPasswordAndConsumesToken(t *testing.T) {
	db := openSetupTestDB(t)
	svc, err := NewSQLSetupService(db)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	token := seedSetupToken(t, db)
	password := "owner-password-123"
	viewer, err := svc.CompleteSetup(context.Background(), SetupInput{Token: token, Email: "Owner@Example.COM", RIDSubject: "rid:owner", Password: password})
	if err != nil {
		t.Fatalf("complete setup: %v", err)
	}
	if viewer.Role != "owner" || viewer.Subject != "rid:owner" {
		t.Fatalf("viewer = %+v", viewer)
	}
	hash, salt := readOwnerCredential(t, db)
	if hash == password || strings.Contains(hash, password) {
		t.Fatalf("stored password hash is plaintext: %q", hash)
	}
	if !verifySetupPassword(password, hash, salt) {
		t.Fatal("stored credential does not verify")
	}
	if got := countSetupRows(t, db, `SELECT COUNT(*) FROM setup_tokens WHERE used_at IS NULL`); got != 0 {
		t.Fatalf("unused tokens = %d", got)
	}
	if _, err := svc.CompleteSetup(context.Background(), SetupInput{Token: token, Email: "second@example.com"}); err == nil {
		t.Fatal("reused setup token succeeded")
	}
	if got := countSetupRows(t, db, `SELECT COUNT(*) FROM paas_ui_users`); got != 1 {
		t.Fatalf("owners = %d", got)
	}
}

func TestCompleteSetupPasswordlessRIDOnly(t *testing.T) {
	db := openSetupTestDB(t)
	svc, err := NewSQLSetupService(db)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	token := seedSetupToken(t, db)
	if _, err := svc.CompleteSetup(context.Background(), SetupInput{Token: token, Email: "rid@example.com", RIDSubject: "rid:owner"}); err != nil {
		t.Fatalf("complete passwordless setup: %v", err)
	}
	hash, salt := readOwnerCredential(t, db)
	if hash != "" || salt != "" {
		t.Fatalf("passwordless owner stored credential hash=%q salt=%q", hash, salt)
	}
}

func TestCompleteSetupOwnerInsertFailureRollsBackToken(t *testing.T) {
	db := openSetupTestDB(t)
	svc, err := NewSQLSetupService(db)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	goodToken := seedSetupToken(t, db)
	duplicateToken := seedSetupToken(t, db)
	if _, err := db.Exec(`INSERT INTO paas_ui_users (name, email, password_hash, salt, role, rid_subject, created_at) VALUES ('Existing', 'existing@example.com', '', '', 'owner', '', ?)`, time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatalf("seed existing user: %v", err)
	}
	if _, err := svc.CompleteSetup(context.Background(), SetupInput{Token: goodToken, Email: "unique@example.com"}); err == nil {
		t.Fatal("setup succeeded with an existing owner")
	}
	if got := countSetupRows(t, db, `SELECT COUNT(*) FROM setup_tokens WHERE token_hash = ? AND used_at IS NULL`, HashSetupToken(goodToken)); got != 1 {
		t.Fatalf("token lost after failed setup: unused rows for token = %d", got)
	}
	if _, err := db.Exec(`DELETE FROM paas_ui_users`); err != nil {
		t.Fatalf("clear existing user: %v", err)
	}
	if _, err := svc.CompleteSetup(context.Background(), SetupInput{Token: goodToken, Email: "unique@example.com"}); err != nil {
		t.Fatalf("retry after rollback: %v", err)
	}
	if got := countSetupRows(t, db, `SELECT COUNT(*) FROM setup_tokens WHERE token_hash = ? AND used_at IS NOT NULL`, HashSetupToken(goodToken)); got != 1 {
		t.Fatalf("token not consumed on successful retry: %d", got)
	}
	if got := countSetupRows(t, db, `SELECT COUNT(*) FROM setup_tokens WHERE token_hash = ? AND used_at IS NULL`, HashSetupToken(duplicateToken)); got != 1 {
		t.Fatalf("unrelated token lost: %d", got)
	}
}

func TestCompleteSetupConcurrentCallsCreateOneOwner(t *testing.T) {
	db := openSetupTestDB(t)
	svc, err := NewSQLSetupService(db)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	token := seedSetupToken(t, db)
	const attempts = 8
	var wg sync.WaitGroup
	errs := make([]error, attempts)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = svc.CompleteSetup(context.Background(), SetupInput{Token: token, Email: fmt.Sprintf("owner%d@example.com", i)})
		}(i)
	}
	wg.Wait()
	successes := 0
	for _, err := range errs {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successes = %d, errors = %v", successes, errs)
	}
	if got := countSetupRows(t, db, `SELECT COUNT(*) FROM paas_ui_users`); got != 1 {
		t.Fatalf("owners = %d", got)
	}
	if got := countSetupRows(t, db, `SELECT COUNT(*) FROM setup_tokens WHERE used_at IS NOT NULL`); got != 1 {
		t.Fatalf("consumed tokens = %d", got)
	}
}

func TestCompleteSetupDuplicateConcurrentTokensCreateOneOwner(t *testing.T) {
	db := openSetupTestDB(t)
	svc, err := NewSQLSetupService(db)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	tokens := []string{seedSetupToken(t, db), seedSetupToken(t, db)}
	var wg sync.WaitGroup
	errs := make([]error, len(tokens))
	for i, token := range tokens {
		wg.Add(1)
		go func(i int, token string) {
			defer wg.Done()
			_, errs[i] = svc.CompleteSetup(context.Background(), SetupInput{Token: token, Email: fmt.Sprintf("owner%d@example.com", i)})
		}(i, token)
	}
	wg.Wait()
	successes := 0
	for _, err := range errs {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successes = %d, errors = %v", successes, errs)
	}
	if got := countSetupRows(t, db, `SELECT COUNT(*) FROM paas_ui_users`); got != 1 {
		t.Fatalf("owners = %d", got)
	}
	if got := countSetupRows(t, db, `SELECT COUNT(*) FROM setup_tokens WHERE used_at IS NOT NULL`); got != 1 {
		t.Fatalf("consumed tokens = %d", got)
	}
}

func TestCompleteSetupZeroOwnerGuardRejectsSecondOwner(t *testing.T) {
	db := openSetupTestDB(t)
	svc, err := NewSQLSetupService(db)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	firstToken := seedSetupToken(t, db)
	if _, err := svc.CompleteSetup(context.Background(), SetupInput{Token: firstToken, Email: "first@example.com"}); err != nil {
		t.Fatalf("first setup: %v", err)
	}
	secondToken := seedSetupToken(t, db)
	_, err = svc.CompleteSetup(context.Background(), SetupInput{Token: secondToken, Email: "second@example.com"})
	if err == nil || !strings.Contains(err.Error(), "owner already exists") {
		t.Fatalf("second setup error = %v", err)
	}
	if got := countSetupRows(t, db, `SELECT COUNT(*) FROM setup_tokens WHERE token_hash = ? AND used_at IS NULL`, HashSetupToken(secondToken)); got != 1 {
		t.Fatalf("second token lost: %d", got)
	}
}

func TestCompleteSetupRejectsExpiredTokenWithoutInsertingOwner(t *testing.T) {
	db := openSetupTestDB(t)
	svc, err := NewSQLSetupService(db)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	raw, err := GenerateRawSetupToken()
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	if err := (&sqlSetupTokenStore{db: db}).InsertSetupToken(context.Background(), HashSetupToken(raw), time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatalf("seed expired token: %v", err)
	}
	if _, err := svc.CompleteSetup(context.Background(), SetupInput{Token: raw, Email: "expired@example.com"}); err == nil {
		t.Fatal("expired token accepted")
	}
	if got := countSetupRows(t, db, `SELECT COUNT(*) FROM paas_ui_users`); got != 0 {
		t.Fatalf("owners after expired token = %d", got)
	}
}
