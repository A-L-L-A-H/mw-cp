package cli_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"moonwitness-control-plane/internal/auth"
	"moonwitness-control-plane/internal/cli"
)

func TestSubcommandsList(t *testing.T) {
	expected := []string{"serve", "install", "setup", "addon", "preview", "node", "backup", "ai-runtime"}
	if len(cli.Subcommands) != len(expected) {
		t.Fatalf("expected %d subcommands, got %d", len(expected), len(cli.Subcommands))
	}
	for i, name := range expected {
		if cli.Subcommands[i] != name {
			t.Errorf("expected subcommand %d to be %q, got %q", i, name, cli.Subcommands[i])
		}
	}
}

func TestExecuteHelpAndEmptyArgs(t *testing.T) {
	if code := cli.Execute("mw-cp", []string{}); code != 0 {
		t.Fatalf("expected 0 for empty args, got %d", code)
	}
	if code := cli.Execute("mwctl", []string{"--help"}); code != 0 {
		t.Fatalf("expected 0 for --help, got %d", code)
	}
}

func TestInstallCommandPersistsSetupTokenAndEnv(t *testing.T) {
	tmpDir := t.TempDir()
	envPath := filepath.Join(tmpDir, ".env.test")
	dbPath := filepath.Join(tmpDir, "control-plane.db")
	t.Setenv("MW_CONTROL_PLANE_DB_PATH", dbPath)

	args := []string{
		"install",
		"--non-interactive",
		"--json",
		"--skip-preflight",
		"--domain", "cloud.local",
		"--email", "ops@local.com",
		"--profile", "paas-minimal",
		"--env-file", envPath,
	}

	code := cli.Execute("mw-cp", args)
	if code != 0 {
		t.Fatalf("install command failed with code %d", code)
	}

	data, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("failed to read generated env file: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "MW_IMAGE_REGISTRY=ghcr.io/a-l-l-a-h") {
		t.Fatalf("expected MW_IMAGE_REGISTRY=ghcr.io/a-l-l-a-h in .env, got:\n%s", content)
	}
	if !strings.Contains(content, "MW_DOMAIN=cloud.local") {
		t.Fatalf("expected MW_DOMAIN=cloud.local in .env, got:\n%s", content)
	}

	// Verify setup_tokens row was persisted in SQLite
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM setup_tokens WHERE used_at IS NULL`).Scan(&count); err != nil {
		t.Fatalf("query setup_tokens: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 active setup token in DB after install, got %d", count)
	}
}

func TestSetupCommandAndTokenRegenerateWithSQLite(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "setup-test.db")
	t.Setenv("MW_CONTROL_PLANE_DB_PATH", dbPath)

	// 1. Setup with bogus token must FAIL (no fake success)
	code := cli.Execute("mw-cp", []string{
		"setup",
		"--non-interactive",
		"--json",
		"--token", "bogus-unpersisted-token",
		"--email", "owner@example.com",
		"--name", "System Owner",
	})
	if code == 0 {
		t.Fatal("expected setup with bogus token to fail, but got exit code 0")
	}

	// 2. Mint a token via `setup token --regenerate`
	code = cli.Execute("mwctl", []string{
		"setup",
		"token",
		"--regenerate",
		"--non-interactive",
		"--json",
	})
	if code != 0 {
		t.Fatalf("setup token --regenerate failed with code %d", code)
	}

	// Mint a known token directly through SQLSetupService to test consumption end-to-end
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	svc, err := auth.NewSQLSetupService(db)
	if err != nil {
		t.Fatalf("NewSQLSetupService: %v", err)
	}
	rawToken, _, err := svc.RegenerateToken(context.Background())
	if err != nil {
		t.Fatalf("RegenerateToken: %v", err)
	}

	// 3. Complete setup via CLI using the valid token
	code = cli.Execute("mw-cp", []string{
		"setup",
		"--non-interactive",
		"--json",
		"--token", rawToken,
		"--email", "owner@example.com",
		"--name", "System Owner",
		"--rid-subject", "rid:owner-1",
	})
	if code != 0 {
		t.Fatalf("setup with valid token failed with code %d", code)
	}

	// 4. Verify owner row was persisted and NeedsSetup is now false
	needs, err := svc.NeedsSetup(context.Background())
	if err != nil {
		t.Fatalf("NeedsSetup: %v", err)
	}
	if needs {
		t.Fatal("expected NeedsSetup to be false after owner creation")
	}

	// 5. Re-using the burned token or calling `setup token --regenerate` after owner exists must FAIL
	code = cli.Execute("mw-cp", []string{
		"setup",
		"--non-interactive",
		"--json",
		"--token", rawToken,
		"--email", "attacker@example.com",
	})
	if code == 0 {
		t.Fatal("expected second setup call after owner exists to fail, got 0")
	}

	code = cli.Execute("mwctl", []string{
		"setup",
		"token",
		"--regenerate",
		"--non-interactive",
		"--json",
	})
	if code == 0 {
		t.Fatal("expected setup token --regenerate after owner exists to fail, got 0")
	}
}

func TestAddonCommands(t *testing.T) {
	if code := cli.Execute("mw-cp", []string{"addon", "list", "--json"}); code != 0 {
		t.Fatalf("addon list failed with code %d", code)
	}
	if code := cli.Execute("mwctl", []string{"preview", "moonwitness/mw-cp#42", "--non-interactive", "--json"}); code != 0 {
		t.Fatalf("preview command failed with code %d", code)
	}
	if code := cli.Execute("mwctl", []string{"node", "status", "--json"}); code != 0 {
		t.Fatalf("node status failed with code %d", code)
	}
	if code := cli.Execute("mwctl", []string{"backup", "list", "--json"}); code != 0 {
		t.Fatalf("backup list failed with code %d", code)
	}
}
