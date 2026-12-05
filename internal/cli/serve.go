package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"moonwitness-control-plane/internal/app"
	"moonwitness-control-plane/internal/config"
)

func newServeCmd() *cobra.Command {
	var (
		addr      string
		stateless bool
	)

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the mw-cp control plane HTTP server",
		Long:  "serve runs the single HTTP server, route matrix, middleware, and background services.",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load()
			if err != nil {
				return fmt.Errorf("config error: %w", err)
			}
			if addr != "" {
				cfg.Addr = addr
			}
			if cmd.Flags().Changed("stateless") {
				cfg.Stateless = stateless
			}

			if opts.jsonOutput {
				_ = outputJSON(map[string]any{
					"status":    "starting",
					"addr":      cfg.Addr,
					"stateless": cfg.Stateless,
				})
			} else {
				fmt.Printf("Starting MoonWitness Control Plane on %s (stateless=%v)...\n", cfg.Addr, cfg.Stateless)
			}

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			a, err := app.New(cfg)
			if err != nil {
				return fmt.Errorf("init error: %w", err)
			}

			if err := a.Run(ctx); err != nil {
				return fmt.Errorf("runtime error: %w", err)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&addr, "addr", "", "HTTP listen address (e.g. :4440)")
	cmd.Flags().BoolVar(&stateless, "stateless", false, "Run in stateless agent worker node mode")

	return cmd
}
