package cli

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	_ "modernc.org/sqlite"

	"moonwitness-control-plane/internal/auth"
	"moonwitness-control-plane/internal/config"
	"moonwitness-control-plane/internal/db"
)

// openSetupService opens the SQLite database configured via MW_CONTROL_PLANE_DB_PATH
// (or the explicit override) and initializes the SQL-backed SetupService.
func openSetupService(dbPathOverride string) (auth.SetupService, *sql.DB, error) {
	dbPath := strings.TrimSpace(dbPathOverride)
	if dbPath == "" {
		cfg, err := config.Load()
		if err != nil {
			return nil, nil, fmt.Errorf("load config: %w", err)
		}
		dbPath = cfg.DBPath
	}
	if strings.TrimSpace(dbPath) == "" {
		dbPath = "control-plane.db"
	}

	dir := filepath.Dir(dbPath)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, nil, fmt.Errorf("prepare db directory %s: %w", dir, err)
		}
	}

	db, err := db.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		return nil, nil, err
	}

	svc, err := auth.NewSQLSetupService(db)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return svc, db, nil
}

func newSetupCmd() *cobra.Command {
	var (
		token      string
		email      string
		name       string
		password   string
		ridSubject string
		dbPath     string
	)

	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Complete first-run super-user onboarding or manage setup tokens",
		Long: `setup completes initial super-user onboarding using a single-use 10-minute setup token.
Once completed, the token is burned in the database, the owner account is persisted, and setup is permanently locked 
(410 Gone).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(token) == "" {
				return fmt.Errorf("--token is required (run '%s setup token --regenerate' if token expired)", cmd.Root().Name())
			}

			if strings.TrimSpace(email) == "" {
				email = "admin@example.com"
			}
			if strings.TrimSpace(name) == "" {
				name = "Owner"
			}

			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			svc, db, err := openSetupService(dbPath)
			if err != nil {
				return err
			}
			defer db.Close()

			needs, err := svc.NeedsSetup(ctx)
			if err != nil {
				return fmt.Errorf("check setup status: %w", err)
			}
			if !needs {
				return fmt.Errorf("setup is closed: owner already exists (410 Gone)")
			}

			viewer, err := svc.CompleteSetup(ctx, auth.SetupInput{
				Token:      strings.TrimSpace(token),
				Name:       strings.TrimSpace(name),
				Email:      strings.TrimSpace(email),
				RIDSubject: strings.TrimSpace(ridSubject),
				Password:   password,
			})
			if err != nil {
				return fmt.Errorf("complete setup: %w", err)
			}

			res := map[string]any{
				"status":      "completed",
				"email":       email,
				"name":        name,
				"subject":     viewer.Subject,
				"role":        viewer.Role,
				"rid_subject": ridSubject,
				"message":     "Super-user onboarding completed successfully. Setup is now permanently locked.",
			}

			human := fmt.Sprintf(`Super-user onboarding completed successfully for %s <%s>.
Account identity bound to: %s (role: %s)
Setup token consumed and permanently invalidated.`, name, email, viewer.Subject, viewer.Role)

			printResult(res, human)
			return nil
		},
	}

	cmd.Flags().StringVar(&token, "token", "", "10-minute single-use setup token")
	cmd.Flags().StringVar(&email, "email", "", "Owner email address")
	cmd.Flags().StringVar(&name, "name", "", "Owner display name")
	cmd.Flags().StringVar(&password, "password", "", "Optional Argon2id break-glass password")
	cmd.Flags().StringVar(&ridSubject, "rid-subject", "", "MoonWitness RID OIDC subject identifier")
	cmd.PersistentFlags().StringVar(&dbPath, "db-path", "", "Optional override for MW_CONTROL_PLANE_DB_PATH")

	// Subcommand `token`
	cmd.AddCommand(newTokenCmd(&dbPath))

	return cmd
}

func newTokenCmd(dbPath *string) *cobra.Command {
	var regenerate bool

	cmd := &cobra.Command{
		Use:   "token",
		Short: "Manage first-run setup tokens",
		Long:  "token manages the single-use 10-minute setup token for super-user onboarding (only allowed while users == 0).",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !regenerate && (len(args) == 0 || args[0] != "regenerate") {
				return fmt.Errorf("specify --regenerate to mint a new setup token")
			}

			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			var override string
			if dbPath != nil {
				override = *dbPath
			}
			svc, db, err := openSetupService(override)
			if err != nil {
				return err
			}
			defer db.Close()

			needs, err := svc.NeedsSetup(ctx)
			if err != nil {
				return fmt.Errorf("check setup status: %w", err)
			}
			if !needs {
				return fmt.Errorf("setup is closed: owner already exists")
			}

			newToken, expiresAt, err := svc.RegenerateToken(ctx)
			if err != nil {
				return fmt.Errorf("regenerate setup token: %w", err)
			}

			res := map[string]any{
				"status":      "regenerated",
				"token":       newToken,
				"token_hash":  auth.HashSetupToken(newToken),
				"expires_at":  expiresAt.Format(time.RFC3339),
				"ttl_minutes": int(auth.SetupTokenTTL.Minutes()),
				"setup_url":   "http://localhost:4440/setup",
				"setup_cli":   fmt.Sprintf("%s setup --token %s", cmd.Root().Name(), newToken),
			}

			human := fmt.Sprintf(`=======================================================
Setup Token Regenerated (Valid for 10 minutes — printed once)
=====================================================
Token:      %s
Expires At: %s

Complete setup via Web:
  http://localhost:4440/setup
  (Enter the token above in the Setup Token field)

Complete setup via CLI:
  %s setup --token %s
=====================================================`, newToken, expiresAt.Format(time.RFC3339), cmd.Root().Name(), newToken)

			printResult(res, human)
			return nil
		},
	}

	cmd.Flags().BoolVar(&regenerate, "regenerate", false, "Mint a replacement 10-minute setup token")

	return cmd
}
