package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// Subcommands defines the canonical v2.1 command tree shared by mw-cp and mwctl.
var Subcommands = []string{
	"serve",
	"install",
	"setup",
	"addon",
	"preview",
	"node",
	"backup",
	"ai-runtime",
}

// NewRootCmd constructs the primary cobra command tree configured for the given binary name.
func NewRootCmd(binaryName string) *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   binaryName,
		Short: fmt.Sprintf("%s — MoonWitness PaaS Control Plane & CLI", binaryName),
		Long: fmt.Sprintf(`%s is the enterprise-minimalist, CGO-free commercial control plane
and command-line interface for MoonWitness PaaS.`, binaryName),
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	// Global persistent flags
	rootCmd.PersistentFlags().BoolVar(&opts.nonInteractive, "non-interactive", false, "Disable interactive TUI prompts (suitable for CI/automation)")
	rootCmd.PersistentFlags().BoolVar(&opts.jsonOutput, "json", false, "Output results in JSON format")

	// Register canonical subcommands
	rootCmd.AddCommand(newServeCmd())
	rootCmd.AddCommand(newInstallCmd())
	rootCmd.AddCommand(newSetupCmd())
	rootCmd.AddCommand(newAddonCmd())
	rootCmd.AddCommand(newPreviewCmd())
	rootCmd.AddCommand(newNodeCmd())
	rootCmd.AddCommand(newBackupCmd())
	rootCmd.AddCommand(newAIRuntimeCmd())

	return rootCmd
}

// Execute runs the shared CLI command tree under the given binary name ("mw-cp" or "mwctl").
// Preserves the existing Execute API contract expected by cmd/mw-cp and cmd/mwctl.
func Execute(binaryName string, args []string) int {
	rootCmd := NewRootCmd(binaryName)

	if len(args) == 0 {
		_ = rootCmd.Help()
		return 0
	}

	rootCmd.SetArgs(args)

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	return 0
}
