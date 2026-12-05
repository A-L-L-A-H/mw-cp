package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	intaddon "moonwitness-control-plane/internal/addon"
	pkgaddon "moonwitness-control-plane/pkg/addon"
)

func newAddonCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "addon",
		Short: "Manage built-in and dynamic signed addons",
		Long: `addon provides lifecycle management (validate, install, upgrade, rollback, uninstall)
for compiled-in Go addons and declarative signed manifests.`,
	}

	cmd.AddCommand(newAddonListCmd())
	cmd.AddCommand(newAddonValidateCmd())
	cmd.AddCommand(newAddonInstallCmd())
	cmd.AddCommand(newAddonUpgradeCmd())
	cmd.AddCommand(newAddonRollbackCmd())
	cmd.AddCommand(newAddonUninstallCmd())

	return cmd
}

func newAddonListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all registered addons",
		RunE: func(cmd *cobra.Command, args []string) error {
			addons := intaddon.DefaultRegistry.List()

			type addonView struct {
				ID           string  `json:"id"`
				Name         string  `json:"name"`
				Version      string  `json:"version"`
				Price        float64 `json:"price"`
				RequiresPlan string  `json:"requires_plan,omitempty"`
			}

			items := make([]addonView, 0, len(addons))
			for _, a := range addons {
				var price float64
				var reqPlan string
				if m := a.Manifest(); m != nil {
					price = m.Price
					reqPlan = m.RequiresPlan
				}
				items = append(items, addonView{
					ID:           a.ID(),
					Name:         a.Name(),
					Version:      a.Version(),
					Price:        price,
					RequiresPlan: reqPlan,
				})
			}

			if opts.jsonOutput {
				return outputJSON(items)
			}

			if len(items) == 0 {
				fmt.Println("No addons registered. Run 'addon install <manifest.yaml>' to install one.")
				return nil
			}

			fmt.Printf("%-20s %-25s %-10s %-10s %-12s\n", "ID", "NAME", "VERSION", "PRICE", "PLAN")
			fmt.Println(strings.Repeat("-", 80))
			for _, it := range items {
				priceStr := "Free"
				if it.Price > 0 {
					priceStr = fmt.Sprintf("$%.2f", it.Price)
				}
				planStr := it.RequiresPlan
				if planStr == "" {
					planStr = "any"
				}
				fmt.Printf("%-20s %-25s %-10s %-10s %-12s\n", it.ID, it.Name, it.Version, priceStr, planStr)
			}
			return nil
		},
	}
}

func newAddonValidateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "validate <path-or-id>",
		Short: "Validate an addon manifest signature, digest, and schema",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := args[0]

			// Check if target is an existing file
			if _, err := os.Stat(target); err == nil {
				m, err := intaddon.LoadManifest(target)
				if err != nil {
					return fmt.Errorf("manifest load error: %w", err)
				}
				if err := intaddon.VerifyManifest(m, nil); err != nil {
					return fmt.Errorf("manifest cryptographic verification failed: %w", err)
				}

				res := map[string]any{
					"valid":   true,
					"id":      m.Metadata.ID,
					"version": m.Metadata.Version,
					"digest":  m.Digest,
					"signed":  m.Signature != "",
					"message": "Manifest is structurally valid and cryptographically verified",
				}
				printResult(res, fmt.Sprintf("✅ Manifest %q (%s v%s) is valid and verified (SHA-256: %s)", target, m.Metadata.ID, m.Metadata.Version, m.Digest))
				return nil
			}

			// Otherwise check registry
			a, ok := intaddon.DefaultRegistry.Get(target)
			if !ok {
				return fmt.Errorf("addon %q not found in registry and file does not exist", target)
			}
			val, err := a.Validate(context.Background(), nil)
			if err != nil {
				return fmt.Errorf("addon validation error: %w", err)
			}

			printResult(val, fmt.Sprintf("Addon %q validation result: valid=%v (errors=%d, warnings=%d)", a.ID(), val.Valid, len(val.Errors), len(val.Warnings)))
			return nil
		},
	}
}

func newAddonInstallCmd() *cobra.Command {
	var envFlags []string

	cmd := &cobra.Command{
		Use:   "install <manifest-path-or-id>",
		Short: "Install an addon from a signed manifest file or registered template",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := args[0]
			ctx := context.Background()

			cfg := parseEnvFlags(envFlags)

			var a pkgaddon.Addon
			if _, err := os.Stat(target); err == nil {
				m, err := intaddon.LoadManifest(target)
				if err != nil {
					return fmt.Errorf("load manifest: %w", err)
				}
				if err := intaddon.VerifyManifest(m, nil); err != nil {
					return fmt.Errorf("manifest verification: %w", err)
				}
				a = intaddon.NewManifestAddon(m)
				if err := intaddon.DefaultRegistry.Register(a); err != nil {
					// If already registered, get existing
					if existing, ok := intaddon.DefaultRegistry.Get(a.ID()); ok {
						a = existing
					}
				}
			} else {
				var ok bool
				a, ok = intaddon.DefaultRegistry.Get(target)
				if !ok {
					return fmt.Errorf("addon %q not found in registry and not a valid file path", target)
				}
			}

			if err := a.Install(ctx, cfg); err != nil {
				return fmt.Errorf("install failed: %w", err)
			}

			res := map[string]any{
				"status":  "installed",
				"id":      a.ID(),
				"version": a.Version(),
				"name":    a.Name(),
			}
			printResult(res, fmt.Sprintf("✅ Addon %s (v%s) successfully installed", a.ID(), a.Version()))
			return nil
		},
	}

	cmd.Flags().StringSliceVar(&envFlags, "env", nil, "Environment variables in KEY=VALUE format")
	return cmd
}

func newAddonUpgradeCmd() *cobra.Command {
	var toVersion string

	cmd := &cobra.Command{
		Use:   "upgrade <addon-id>",
		Short: "Upgrade an installed addon with automated health gate and rollback",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]
			if toVersion == "" {
				return fmt.Errorf("--to-version is required")
			}

			a, ok := intaddon.DefaultRegistry.Get(id)
			if !ok {
				return fmt.Errorf("addon %q is not installed or registered", id)
			}

			fromVersion := a.Version()
			ctx := context.Background()
			if err := a.Upgrade(ctx, fromVersion, toVersion, nil); err != nil {
				return fmt.Errorf("upgrade failed: %w", err)
			}

			res := map[string]any{
				"status":       "upgraded",
				"id":           a.ID(),
				"from_version": fromVersion,
				"to_version":   toVersion,
			}
			printResult(res, fmt.Sprintf("✅ Addon %s upgraded from v%s to v%s", id, fromVersion, toVersion))
			return nil
		},
	}

	cmd.Flags().StringVar(&toVersion, "to-version", "", "Target version to upgrade to")
	_ = cmd.MarkFlagRequired("to-version")
	return cmd
}

func newAddonRollbackCmd() *cobra.Command {
	var toVersion string

	cmd := &cobra.Command{
		Use:   "rollback <addon-id>",
		Short: "Roll back an addon to a previous version",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]
			if toVersion == "" {
				return fmt.Errorf("--to-version is required")
			}

			a, ok := intaddon.DefaultRegistry.Get(id)
			if !ok {
				return fmt.Errorf("addon %q is not installed", id)
			}

			ctx := context.Background()
			if err := a.Rollback(ctx, toVersion, nil); err != nil {
				return fmt.Errorf("rollback failed: %w", err)
			}

			res := map[string]any{
				"status":     "rolled_back",
				"id":         a.ID(),
				"to_version": toVersion,
			}
			printResult(res, fmt.Sprintf("Addon %s rolled back to v%s", id, toVersion))
			return nil
		},
	}

	cmd.Flags().StringVar(&toVersion, "to-version", "", "Target version to roll back to")
	_ = cmd.MarkFlagRequired("to-version")
	return cmd
}

func newAddonUninstallCmd() *cobra.Command {
	var purge bool

	cmd := &cobra.Command{
		Use:   "uninstall <addon-id>",
		Short: "Uninstall an addon and optionally purge persistent data",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]

			a, ok := intaddon.DefaultRegistry.Get(id)
			if !ok {
				return fmt.Errorf("addon %q is not installed", id)
			}

			ctx := context.Background()
			if err := a.Uninstall(ctx, purge); err != nil {
				return fmt.Errorf("uninstall failed: %w", err)
			}

			intaddon.DefaultRegistry.Unregister(id)

			res := map[string]any{
				"status": "uninstalled",
				"id":     id,
				"purged": purge,
			}
			printResult(res, fmt.Sprintf("Addon %s uninstalled (purged=%v)", id, purge))
			return nil
		},
	}

	cmd.Flags().BoolVar(&purge, "purge", false, "Delete all persistent volumes and data")
	return cmd
}

func parseEnvFlags(flags []string) map[string]string {
	res := make(map[string]string)
	for _, f := range flags {
		parts := strings.SplitN(f, "=", 2)
		if len(parts) == 2 {
			res[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	return res
}
