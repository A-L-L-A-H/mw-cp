package cli

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"moonwitness-control-plane/airuntime"
)

// newAIRuntimeCmd starts the AI execution runtime.
//
// It lives in the same binary as the control plane but runs as its own process:
// one artifact to build and ship, while a provider adapter crash takes down the
// runtime and not the control plane. CP reaches it over loopback only.
func newAIRuntimeCmd() *cobra.Command {
	var (
		listen  string
		catalog string
	)

	cmd := &cobra.Command{
		Use:   "ai-runtime",
		Short: "Run the internal AI execution runtime (Bifrost)",
		Long: `ai-runtime executes AI requests through Bifrost, the Go provider gateway.

It is not a public service. It binds loopback only, requires the shared token
MW CP presents, and refuses to start if the catalog would let the mw-free alias
reach a paid model. Start it alongside serve; MW CP is the only entry point.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			path := catalog
			if path == "" {
				path = os.Getenv(airuntime.CatalogFileEnv)
			}
			loaded, err := airuntime.LoadCatalog(path)
			if err != nil {
				return fmt.Errorf("catalog error: %w", err)
			}

			token := os.Getenv(airuntime.TokenEnv)
			if token == "" {
				return fmt.Errorf("%s must be set: the runtime refuses to run unauthenticated", airuntime.TokenEnv)
			}

			logger := log.New(os.Stderr, "", log.LstdFlags|log.LUTC)

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			gateway, err := airuntime.NewGateway(ctx, loaded)
			if err != nil {
				return fmt.Errorf("init error: %w", err)
			}
			defer gateway.Shutdown()

			server, err := airuntime.NewServer(gateway, token, logger)
			if err != nil {
				return fmt.Errorf("init error: %w", err)
			}

			if opts.jsonOutput {
				_ = outputJSON(map[string]any{
					"status":    "starting",
					"listen":    listen,
					"providers": gateway.ActiveProviders(),
					"aliases":   loaded.Aliases(),
				})
			}

			return server.Serve(ctx, listen)
		},
	}

	cmd.Flags().StringVar(&listen, "listen", airuntime.DefaultListen,
		"loopback listen address (the runtime refuses a routable address)")
	cmd.Flags().StringVar(&catalog, "catalog", "",
		"AI catalog path (defaults to $"+airuntime.CatalogFileEnv+")")

	return cmd
}
