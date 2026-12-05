package docker

import (
	"context"
	"io"
)

// ExecRequest describes a bounded container exec invocation (e.g., pg_dump, easytier-cli join).
// Arbitrary handler input must never be passed directly to Exec.
type ExecRequest struct {
	Container string
	Args      []string
	Stdin     io.Reader
}

// ExecResult captures command output and exit code.
type ExecResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Executor abstracts all Docker / Compose operations so handlers never call exec.Command directly.
// Enables clean unit testing with fakes and enforces socket-proxy EXEC policy.
type Executor interface {
	Run(ctx context.Context, args ...string) (ExecResult, error)
	ComposeUp(ctx context.Context, projectDir string, composeFile string) error
	ComposeDown(ctx context.Context, projectDir string, composeFile string) error
	Exec(ctx context.Context, req ExecRequest) (ExecResult, error)
}
