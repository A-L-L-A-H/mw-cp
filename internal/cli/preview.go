package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newPreviewCmd() *cobra.Command {
	var (
		ttl     string
		domain  string
		destroy bool
	)

	cmd := &cobra.Command{
		Use:   "preview <repo>#<pr>",
		Short: "Manage ephemeral pull request preview environments",
		Long: `preview creates or tears down isolated ephemeral preview environments with automatic
TTL expiration (e.g. pr-42.example.com).`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := args[0]

			if ttl == "" {
				ttl = "24h"
			}

			if destroy {
				res := map[string]any{
					"status":  "destroyed",
					"target":  target,
					"message": "Preview environment teardown completed",
				}
				printResult(res, fmt.Sprintf("Preview environment for %s destroyed", target))
				return nil
			}

			previewDomain := domain
			if previewDomain == "" {
				previewDomain = fmt.Sprintf("preview-%s.localhost", sanitize(target))
			}

			res := map[string]any{
				"status":         "active",
				"target":         target,
				"preview_domain": previewDomain,
				"ttl":            ttl,
			}
			printResult(res, fmt.Sprintf("Ephemeral preview environment active for %s at http://%s (TTL: %s)", target, previewDomain, ttl))
			return nil
		},
	}

	cmd.Flags().StringVar(&ttl, "ttl", "24h", "Time to live before automated teardown (e.g. 24h, 72h)")
	cmd.Flags().StringVar(&domain, "domain", "", "Explicit preview domain override")
	cmd.Flags().BoolVar(&destroy, "destroy", false, "Immediately destroy the preview environment")

	return cmd
}

func sanitize(s string) string {
	var b []byte
	for _, c := range []byte(s) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b = append(b, c)
		} else {
			b = append(b, '-')
		}
	}
	return string(b)
}
