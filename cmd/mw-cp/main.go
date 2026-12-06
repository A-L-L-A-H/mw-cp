package main

import (
	"os"
	"strings"

	legacy "moonwitness-control-plane"
	"moonwitness-control-plane/internal/cli"
)

// v21Enabled mirrors config.envFlag for the single startup decision that must
// happen before the CLI tree exists. Keep the spellings in sync with
// internal/config.EnvFlag semantics. A master flag of "off"/unset means the
// historical legacy.Serve() path, byte-for-byte identical to today's serve.
func v21Enabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("MW_ENABLE_V21_ACTIVATION"))) {
	case "on", "1", "true", "yes":
		return true
	default:
		return false
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		if v21Enabled() {
			// v2.1 activation: go through Cobra -> internal/app.New -> single mux.
			os.Exit(cli.Execute("mw-cp", os.Args[1:]))
		}
		// No flags (or master off): preserve the complete production PaaS server.
		legacy.Serve()
		return
	}
	// ai-runtime is a separate process by design and must not depend on the
	// v2.1 activation flag: the deployment starts it explicitly.
	os.Exit(cli.Execute("mw-cp", os.Args[1:]))
}
