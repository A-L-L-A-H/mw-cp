package docker

import (
	"context"
	"errors"
)

// SocketProxyExecutor implements Executor against tecnativa/docker-socket-proxy on mw-control.
// Security invariants (Blueprint §6):
//   - Reachable exclusively on the mw-control network (isolated from mw-apps user containers).
//   - Proxy sets EXEC: "1" (for pg_dump/easytier-cli) and keeps SYSTEM/AUTH/SECRETS/SWARM at "0".
//   - Enforces strict container/command allowlists before forwarding exec calls.
//
// TODO(phase-1): Implement HTTP/TCP client calls against DOCKER_HOST (tcp://docker-socket-proxy:2375).
type SocketProxyExecutor struct {
	Endpoint string
}

// NewSocketProxyExecutor creates a SocketProxyExecutor for the given proxy endpoint.
func NewSocketProxyExecutor(endpoint string) *SocketProxyExecutor {
	return &SocketProxyExecutor{Endpoint: endpoint}
}

func (e *SocketProxyExecutor) Run(ctx context.Context, args ...string) (ExecResult, error) {
	// TODO(phase-1): Dispatch safe Docker API/CLI operations via proxy endpoint.
	return ExecResult{}, errors.New("docker.SocketProxyExecutor.Run: not implemented")
}

func (e *SocketProxyExecutor) ComposeUp(ctx context.Context, projectDir string, composeFile string) error {
	// TODO(phase-1): Execute compose up with DOCKER_HOST=e.Endpoint.
	return errors.New("docker.SocketProxyExecutor.ComposeUp: not implemented")
}

func (e *SocketProxyExecutor) ComposeDown(ctx context.Context, projectDir string, composeFile string) error {
	// TODO(phase-1): Execute compose down with DOCKER_HOST=e.Endpoint.
	return errors.New("docker.SocketProxyExecutor.ComposeDown: not implemented")
}

func (e *SocketProxyExecutor) Exec(ctx context.Context, req ExecRequest) (ExecResult, error) {
	// TODO(phase-1): Validate allowlisted exec target before invoking /containers/{id}/exec.
	return ExecResult{}, errors.New("docker.SocketProxyExecutor.Exec: not implemented")
}
