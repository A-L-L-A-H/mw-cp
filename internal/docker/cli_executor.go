package docker

import (
	"context"
	"errors"
)

// CLIExecutor implements Executor by invoking the local docker / docker compose binaries.
// Requires docker.io and docker-compose-plugin from Docker's official apt repo in the debian:12-slim runtime image.
// TODO(phase-1): Port verified command execution from docker_driver.go and paas_ops.go.
type CLIExecutor struct {
	DockerHost string
}

// NewCLIExecutor constructs a CLIExecutor.
func NewCLIExecutor(dockerHost string) *CLIExecutor {
	return &CLIExecutor{DockerHost: dockerHost}
}

func (e *CLIExecutor) Run(ctx context.Context, args ...string) (ExecResult, error) {
	// TODO(phase-1): Invoke `docker` with DOCKER_HOST=e.DockerHost and bounded timeout.
	return ExecResult{}, errors.New("docker.CLIExecutor.Run: not implemented")
}

func (e *CLIExecutor) ComposeUp(ctx context.Context, projectDir string, composeFile string) error {
	// TODO(phase-1): Invoke `docker compose -f <composeFile> up -d` inside projectDir.
	return errors.New("docker.CLIExecutor.ComposeUp: not implemented")
}

func (e *CLIExecutor) ComposeDown(ctx context.Context, projectDir string, composeFile string) error {
	// TODO(phase-1): Invoke `docker compose -f <composeFile> down` inside projectDir.
	return errors.New("docker.CLIExecutor.ComposeDown: not implemented")
}

func (e *CLIExecutor) Exec(ctx context.Context, req ExecRequest) (ExecResult, error) {
	// TODO(phase-1): Enforce allowlisted container exec policy (pg_dump/pg_restore/easytier-cli).
	return ExecResult{}, errors.New("docker.CLIExecutor.Exec: not implemented")
}
