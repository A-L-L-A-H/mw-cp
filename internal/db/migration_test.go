package db

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestOpenSQLiteAppliesPragmasAndReplaySafe(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "control-plane.db")

	db, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	var busy, foreignKeys int
	var journalMode string
	if err := db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busy); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if busy != 5000 || foreignKeys != 1 || journalMode != "wal" {
		t.Fatalf("SQLite pragmas: busy=%d foreign_keys=%d journal=%s", busy, foreignKeys, journalMode)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO setup_tokens(id, token_hash, expires_at) VALUES ('1', 'hash', datetime('now'))`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = OpenSQLite(ctx, path)
	if err != nil {
		t.Fatalf("OpenSQLite replay: %v", err)
	}
	defer db.Close()
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM setup_tokens WHERE id = '1'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("existing row lost on replay: got %d", count)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM atlas_schema_revisions WHERE version = '202512040001_v21_initial'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("migration history count: got %d, want 1", count)
	}
}

func TestRunMigrationsUnsupportedDialect(t *testing.T) {
	if err := RunMigrations(context.Background(), &sql.DB{}, "mysql"); err == nil {
		t.Fatal("expected unsupported dialect error")
	}
}
