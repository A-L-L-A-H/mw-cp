package cli

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/mattn/go-isatty"
)

type globalOptions struct {
	nonInteractive bool
	jsonOutput     bool
}

var opts globalOptions

// isInteractive returns true if interactive TUI prompts are permitted.
func isInteractive() bool {
	if opts.nonInteractive {
		return false
	}
	fd := os.Stdin.Fd()
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

// outputJSON writes formatted JSON to stdout.
func outputJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// printResult handles either structured JSON output or human-friendly text.
func printResult(jsonObj any, humanMessage string) {
	if opts.jsonOutput {
		if err := outputJSON(jsonObj); err != nil {
			fmt.Fprintf(os.Stderr, "error encoding json output: %v\n", err)
		}
		return
	}
	if humanMessage != "" {
		fmt.Println(humanMessage)
	}
}
