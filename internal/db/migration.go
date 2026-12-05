package db

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"net/url"
	"sort"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

//go:embed migrations/sqlite/*.sql migrations/postgres/*.sql
var migrationFiles embed.FS

const (
	SQLiteDialect   = "sqlite"
	PostgresDialect = "postgres"
)

// OpenSQLite opens a SQLite pool with replay-safe runtime pragmas.
func OpenSQLite(ctx context.Context, path string) (*sql.DB, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("db: sqlite path is required")
	}
	q := url.Values{}
	q.Set("_pragma", "busy_timeout(5000)")
	q.Set("_pragma", "journal_mode(WAL)")
	q.Set("_pragma", "foreign_keys(1)")
	q.Set("_pragma", "synchronous(NORMAL)")
	connectionURL := path
	if !strings.Contains(path, "?") {
		connectionURL += "?" + q.Encode()
	}
	db, err := sql.Open("sqlite", connectionURL)
	if err != nil {
		return nil, fmt.Errorf("db: open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := ConfigureSQLite(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("db: ping sqlite: %w", err)
	}
	if err := RunMigrations(ctx, db, SQLiteDialect); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// ConfigureSQLite applies SQLite pragmas and verifies foreign keys.
func ConfigureSQLite(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("db: sqlite database is required")
	}
	for _, pragma := range []string{
		"PRAGMA busy_timeout = 5000",
		"PRAGMA journal_mode = WAL",
		"PRAGMA foreign_keys = ON",
		"PRAGMA synchronous = NORMAL",
	} {
		rows, err := db.QueryContext(ctx, pragma)
		if err != nil {
			return fmt.Errorf("db: configure sqlite (%s): %w", pragma, err)
		}
		rows.Close()
	}
	var foreignKeys int
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		return fmt.Errorf("db: verify foreign_keys: %w", err)
	}
	if foreignKeys != 1 {
		return fmt.Errorf("db: foreign_keys pragma is not enabled")
	}
	return nil
}

// OpenDatabase opens and migrates the configured database dialect.
func OpenDatabase(ctx context.Context, dialect, sqlitePathOrPostgresDSN string) (*sql.DB, error) {
	switch strings.ToLower(strings.TrimSpace(dialect)) {
	case "", SQLiteDialect:
		return OpenSQLite(ctx, sqlitePathOrPostgresDSN)
	case PostgresDialect:
		if strings.TrimSpace(sqlitePathOrPostgresDSN) == "" {
			return nil, fmt.Errorf("db: postgres DSN is required")
		}
		db, err := sql.Open("pgx", sqlitePathOrPostgresDSN)
		if err != nil {
			return nil, fmt.Errorf("db: open postgres: %w", err)
		}
		if err := db.PingContext(ctx); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("db: ping postgres: %w", err)
		}
		if err := RunMigrations(ctx, db, PostgresDialect); err != nil {
			_ = db.Close()
			return nil, err
		}
		return db, nil
	default:
		return nil, fmt.Errorf("db: unsupported database dialect %q", dialect)
	}
}

// RunMigrations applies embedded versioned SQL once. Migration history makes
// replay safe and leaves CREATE IF NOT EXISTS as the legacy replay contract.
func RunMigrations(ctx context.Context, db *sql.DB, dialect string) error {
	if db == nil {
		return fmt.Errorf("db: migration database is required")
	}
	dialect = strings.ToLower(strings.TrimSpace(dialect))
	if dialect != SQLiteDialect && dialect != PostgresDialect {
		return fmt.Errorf("db: unsupported migration dialect %q", dialect)
	}
	if _, err := db.ExecContext(ctx, migrationHistoryDDL(dialect)); err != nil {
		return fmt.Errorf("db: create migration history: %w", err)
	}
	prefix := "migrations/" + dialect
	entries, err := migrationFiles.ReadDir(prefix)
	if err != nil {
		return fmt.Errorf("db: read %s migrations: %w", dialect, err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		version := strings.TrimSuffix(name, ".sql")
		var count int
		var err error
		if dialect == PostgresDialect {
			err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM atlas_schema_revisions WHERE version = $1", version).Scan(&count)
		} else {
			err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM atlas_schema_revisions WHERE version = ?", version).Scan(&count)
		}
		if err != nil {
			return fmt.Errorf("db: read migration history %s: %w", version, err)
		}
		if count > 0 {
			continue
		}
		body, err := migrationFiles.ReadFile(prefix + "/" + name)
		if err != nil {
			return fmt.Errorf("db: read migration %s: %w", name, err)
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("db: begin migration %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("db: apply migration %s: %w", name, err)
		}
		if dialect == PostgresDialect {
			_, err = tx.ExecContext(ctx, "INSERT INTO atlas_schema_revisions(version, description) VALUES ($1, $2)", version, name)
		} else {
			_, err = tx.ExecContext(ctx, "INSERT INTO atlas_schema_revisions(version, description) VALUES (?, ?)", version, name)
		}
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("db: record migration %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("db: commit migration %s: %w", name, err)
		}
	}
	return nil
}

func migrationHistoryDDL(dialect string) string {
	if dialect == PostgresDialect {
		return `CREATE TABLE IF NOT EXISTS atlas_schema_revisions (version TEXT PRIMARY KEY, description TEXT NOT NULL DEFAULT '', applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`
	}
	return `CREATE TABLE IF NOT EXISTS atlas_schema_revisions (version TEXT PRIMARY KEY, description TEXT NOT NULL DEFAULT '', applied_at TEXT NOT NULL DEFAULT (datetime('now')))`
}
