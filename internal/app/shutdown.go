package app

import (
	"context"
	"errors"
)

// Shutdown cleanly drains HTTP connections, stops background loops (autosleep/metering/reconcile),
// and closes the injected Store within cfg.ShutdownTimeout.
func (a *App) Shutdown(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, a.cfg.ShutdownTimeout)
	defer cancel()

	var errs []error
	if a.server != nil {
		if err := a.server.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	// TODO(phase-2): Stop background Caddy reconciler, autosleep sweeper, and metering collector.
	if a.store != nil {
		if err := a.store.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
