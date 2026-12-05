package cli

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/huh"
	"github.com/spf13/cobra"

	"moonwitness-control-plane/internal/auth"
)

type PreflightResult struct {
	DockerCompose bool     `json:"docker_compose"`
	PortsFree     bool     `json:"ports_free"`
	DNSResolves   bool     `json:"dns_resolves"`
	Outbound443   bool     `json:"outbound_443"`
	Warnings      []string `json:"warnings,omitempty"`
	Errors        []string `json:"errors,omitempty"`
}

func newInstallCmd() *cobra.Command {
	var (
		domain        string
		email         string
		profile       string
		oidcProvider  string
		exposure      string
		envFilePath   string
		dbPath        string
		skipPreflight bool
	)

	cmd := &cobra.Command{
		Use:   "install",
		Short: "Interactive installer for MoonWitness PaaS stack",
		Long: `install performs preflight verification, collects configuration via interactive
prompts (or flags in non-interactive mode), generates the production .env file (0600)
with MW_IMAGE_REGISTRY=ghcr.io/a-l-l-a-h, persists a single-use 10-minute setup token hash
in SQLite via auth.NewSQLSetupService, and prints the setup URL once.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Defaults
			if domain == "" {
				domain = "localhost"
			}
			if email == "" {
				email = "admin@example.com"
			}
			if profile == "" {
				profile = "paas-minimal"
			}
			if oidcProvider == "" {
				oidcProvider = "mw-rid"
			}
			if exposure == "" {
				exposure = "public"
			}
			if envFilePath == "" {
				envFilePath = ".env"
			}

			// 1. Preflight
			var preflight PreflightResult
			if !skipPreflight {
				preflight = runPreflight(domain)
				if len(preflight.Errors) > 0 && !opts.nonInteractive {
					fmt.Println("⚠️  Preflight warnings detected:")
					for _, e := range preflight.Errors {
						fmt.Printf("   - %s\n", e)
					}
				}
			} else {
				preflight = PreflightResult{
					DockerCompose: true,
					PortsFree:     true,
					DNSResolves:   true,
					Outbound443:   true,
				}
			}

			// 2. Interactive Prompts if interactive
			if isInteractive() {
				form := huh.NewForm(
					huh.NewGroup(
						huh.NewInput().
							Title("Root Domain").
							Description("Base domain for apps and control plane (e.g. example.com or localhost)").
							Value(&domain),
						huh.NewInput().
							Title("ACME TLS Email").
							Description("Email address for Let's Encrypt TLS certificates").
							Value(&email),
						huh.NewSelect[string]().
							Title("Stack Profile").
							Description("Select initial deployment bundle").
							Options(
								huh.NewOption("PaaS Minimal (Docker, Caddy, mw-cp)", "paas-minimal"),
								huh.NewOption("Business Suite (PaaS + CRM + ERP)", "business"),
								huh.NewOption("ISP Edge Node (Scale-to-zero + RADIUS)", "isp"),
								huh.NewOption("Full Suite (All packs + AI Agents)", "full"),
							).
							Value(&profile),
						huh.NewSelect[string]().
							Title("OIDC Identity Provider").
							Options(
								huh.NewOption("MoonWitness RID (Built-in)", "mw-rid"),
								huh.NewOption("External OIDC Provider", "external"),
							).
							Value(&oidcProvider),
						huh.NewSelect[string]().
							Title("Control Plane Exposure").
							Options(
								huh.NewOption("Public (Domain + TLS)", "public"),
								huh.NewOption("Mesh Only (EasyTier Overlay)", "mesh-only"),
							).
							Value(&exposure),
					),
				)

				if err := form.Run(); err != nil {
					return fmt.Errorf("interactive form cancelled or failed: %w", err)
				}
			}

			// 3. Generate Secrets & Persist First-Run Setup Token in DB
			sessionSecret, err := auth.NewRandomSecret(32)
			if err != nil {
				return fmt.Errorf("generate session secret: %w", err)
			}
			caddyAskToken, err := auth.NewRandomSecret(16)
			if err != nil {
				return fmt.Errorf("generate caddy ask token: %w", err)
			}

			resolvedDBPath := strings.TrimSpace(dbPath)
			if resolvedDBPath == "" && strings.TrimSpace(os.Getenv("MW_CONTROL_PLANE_DB_PATH")) == "" && strings.TrimSpace(os.Getenv("MW_DB_PATH")) == "" {
				resolvedDBPath = filepath.Join(filepath.Dir(envFilePath), "control-plane.db")
			}

			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			svc, db, err := openSetupService(resolvedDBPath)
			if err != nil {
				return fmt.Errorf("init setup service: %w", err)
			}
			defer db.Close()

			needsSetup, err := svc.NeedsSetup(ctx)
			if err != nil {
				return fmt.Errorf("check setup status: %w", err)
			}

			var setupToken string
			var expiresAt time.Time
			if needsSetup {
				setupToken, expiresAt, err = svc.GenerateToken(ctx)
				if err != nil {
					return fmt.Errorf("generate setup token: %w", err)
				}
			}

			// 4. Write .env with strict 0600 permissions
			envContent := buildEnvContent(domain, email, profile, oidcProvider, exposure, sessionSecret, caddyAskToken)
			if err := writeEnvFile(envFilePath, envContent); err != nil {
				return fmt.Errorf("failed writing %s: %w", envFilePath, err)
			}

			setupURL := ""
			setupCLI := ""
			if setupToken != "" {
				setupURL = fmt.Sprintf("http://%s:4440/setup", domain)
				setupCLI = fmt.Sprintf("%s setup --token %s", cmd.Root().Name(), setupToken)
			}

			res := map[string]any{
				"status":      "success",
				"domain":      domain,
				"email":       email,
				"profile":     profile,
				"oidc":        oidcProvider,
				"exposure":    exposure,
				"env_file":    envFilePath,
				"needs_setup": needsSetup,
				"setup_token": setupToken,
				"setup_url":   setupURL,
				"setup_cli":   setupCLI,
				"preflight":   preflight,
			}
			if !expiresAt.IsZero() {
				res["setup_expires_at"] = expiresAt.Format(time.RFC3339)
			}

			var human string
			if needsSetup {
				human = fmt.Sprintf(`=======================================================
MoonWitness PaaS Installation Complete
=======================================================
Configuration written to: %s (mode 0600)
Image Registry:           ghcr.io/a-l-l-a-h
Domain:                   %s
Profile:                  %s

First-Run Super-User Onboarding:
A 10-minute single-use setup token has been generated (printed once):
Setup Token: %s
Expires At:  %s

Complete setup via Web:
  %s

Or complete setup via CLI:
  %s
=======================================================`, envFilePath, domain, profile, setupToken, expiresAt.Format(time.RFC3339), setupURL, setupCLI)
			} else {
				human = fmt.Sprintf(`=======================================================
MoonWitness PaaS Installation Complete
=======================================================
Configuration written to: %s (mode 0600)
Image Registry:           ghcr.io/a-l-l-a-h
Domain:                   %s
Profile:                  %s

Super-user onboarding is already complete (owner exists).
=======================================================`, envFilePath, domain, profile)
			}

			printResult(res, human)
			return nil
		},
	}

	cmd.Flags().StringVar(&domain, "domain", "", "Root domain (default localhost)")
	cmd.Flags().StringVar(&email, "email", "", "ACME TLS contact email")
	cmd.Flags().StringVar(&profile, "profile", "", "Stack profile (paas-minimal|business|isp|full)")
	cmd.Flags().StringVar(&oidcProvider, "oidc", "", "OIDC provider (mw-rid|external)")
	cmd.Flags().StringVar(&exposure, "exposure", "", "Exposure (public|mesh-only)")
	cmd.Flags().StringVar(&envFilePath, "env-file", ".env", "Target path for .env file")
	cmd.Flags().StringVar(&dbPath, "db-path", "", "Optional override for MW_CONTROL_PLANE_DB_PATH")
	cmd.Flags().BoolVar(&skipPreflight, "skip-preflight", false, "Skip network and docker preflight checks")

	return cmd
}

func runPreflight(domain string) PreflightResult {
	res := PreflightResult{
		DockerCompose: true,
		PortsFree:     true,
		DNSResolves:   true,
		Outbound443:   true,
	}

	// 1. Docker Compose v2 check
	cmd := exec.Command("docker", "compose", "version")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "Docker Compose") {
		res.DockerCompose = false
		res.Warnings = append(res.Warnings, "Docker Compose v2 not found or not in PATH")
	}

	// 2. Port conflict check (80, 443, 4440)
	ports := []int{80, 443, 4440}
	for _, p := range ports {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			res.PortsFree = false
			res.Warnings = append(res.Warnings, fmt.Sprintf("Port %d is already in use or unavailable", p))
		} else {
			_ = l.Close()
		}
	}

	// 3. DNS resolution check if not localhost
	if domain != "localhost" && domain != "127.0.0.1" && !strings.HasSuffix(domain, ".local") {
		ctxDialer := net.Dialer{Timeout: 2 * time.Second}
		_, err := ctxDialer.Dial("tcp", "1.1.1.1:53")
		if err == nil {
			addrs, err := net.LookupHost(domain)
			if err != nil || len(addrs) == 0 {
				res.DNSResolves = false
				res.Warnings = append(res.Warnings, fmt.Sprintf("Domain %s does not yet resolve in public DNS", domain))
			}
		}
	}

	// 4. Outbound 443 connectivity check
	conn, err := net.DialTimeout("tcp", "ghcr.io:443", 3*time.Second)
	if err != nil {
		res.Outbound443 = false
		res.Warnings = append(res.Warnings, "Outbound HTTPS (port 443) to ghcr.io is blocked or timed out")
	} else {
		_ = conn.Close()
	}

	return res
}

func buildEnvContent(domain, email, profile, oidc, exposure, sessionSecret, caddyAskToken string) string {
	return fmt.Sprintf(`# MoonWitness PaaS Environment Configuration
# Automatically generated by 'mw-cp install'
# File permissions must be kept 0600

MW_IMAGE_REGISTRY=ghcr.io/a-l-l-a-h
MW_DOMAIN=%s
MW_ACME_EMAIL=%s
MW_PROFILE=%s
MW_OIDC_PROVIDER=%s
MW_EXPOSURE=%s
MW_SESSION_SECRET=%s
MW_CADDY_ASK_TOKEN=%s
MW_CONTROL_PLANE_DB_PATH=/data/control-plane.db
MW_PAAS_UI_ADDR=:4440
`, domain, email, profile, oidc, exposure, sessionSecret, caddyAskToken)
}

func writeEnvFile(path string, content string) error {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}
	// Write with strict 0600 permissions
	return os.WriteFile(path, []byte(content), 0600)
}
