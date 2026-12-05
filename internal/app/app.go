package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	_ "modernc.org/sqlite"
	"moonwitness-control-plane/ent"
	_ "moonwitness-control-plane/ent/runtime" // registers privacy policies, hooks, defaults
	"moonwitness-control-plane/internal/auth"
	"moonwitness-control-plane/internal/config"
	"moonwitness-control-plane/internal/controlplane"
	"moonwitness-control-plane/internal/db"
	"moonwitness-control-plane/internal/docker"
	"moonwitness-control-plane/internal/ui"
)

// Build metadata (set via -ldflags at release time).
var (
	version   = "v2.1.0"
	buildDate string
)

// Store is the injected persistence boundary (no global DB *sql.DB).
type Store interface {
	Close() error
	IsStateless() bool
}

// SQLiteStore owns the one application database/sql pool.
type SQLiteStore struct {
	db *sql.DB
}

func (s *SQLiteStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (*SQLiteStore) IsStateless() bool { return false }

// StatelessStore is a no-op Store used on stateless worker nodes.
type StatelessStore struct{}

func (StatelessStore) Close() error      { return nil }
func (StatelessStore) IsStateless() bool { return true }

// App is the single composition root for mw-cp v2.1.
// Owns exactly one Store, one Docker Executor, one Authenticator, one Server.
type App struct {
	cfg             config.Config
	store           Store
	executor        docker.Executor
	auth            auth.Authenticator
	server          *controlplane.Server
	caddyReconciler *controlplane.CaddyReconciler
}

// New wires all v2.1 dependencies from cfg without any package-level globals.
func New(cfg config.Config) (*App, error) {
	var store Store
	var database *sql.DB
	if cfg.Stateless {
		store = StatelessStore{}
	} else {
		var source string
		switch cfg.DBDialect {
		case "", db.SQLiteDialect:
			source = cfg.DBPath
			if source == "" {
				return nil, errors.New("SQLite database path is required")
			}
			if source != ":memory:" {
				if err := os.MkdirAll(filepath.Dir(source), 0o700); err != nil {
					return nil, fmt.Errorf("create database directory: %w", err)
				}
			}
		case db.PostgresDialect:
			source = cfg.PostgresDSN
		default:
			return nil, fmt.Errorf("unsupported database dialect %q", cfg.DBDialect)
		}
		opened, err := db.OpenDatabase(context.Background(), cfg.DBDialect, source)
		if err != nil {
			return nil, fmt.Errorf("open migrated control-plane store: %w", err)
		}
		database = opened
		store = &SQLiteStore{db: database}
	}

	var exec docker.Executor
	if cfg.DockerHost != "" {
		exec = docker.NewSocketProxyExecutor(cfg.DockerHost)
	} else {
		exec = docker.NewCLIExecutor("")
	}

	authenticator := auth.NewFailClosedAuthenticator(auth.OIDCConfig{
		Issuer:  cfg.RIDIssuer,
		JWKSURL: cfg.RIDJWKSURL,
	}, cfg.SessionSecret, cfg.CaddyAskToken)

	// Build route matrix with dependency-injected handlers
	flags := config.ActivationFlags{
		V21Enabled:          cfg.EnableV21Activation,
		DynamicCaddyEnabled: cfg.EnableDynamicCaddy,
		MWUIEmbeddedEnabled: cfg.EnableMWUIEmbedded,
	}
	routes := controlplane.Routes(controlplane.RoutesDeps{
		Client:        nil, // Will be set when v2.1 is enabled
		Authenticator: authenticator,
		SetupService:  nil, // Will be set when v2.1 is enabled
		Flags:         flags,
	})

	var opts controlplane.ServerOptions
	var caddyReconciler *controlplane.CaddyReconciler

	// v2.1 activation path. When the master flag is off the v2.1 route matrix is
	// still built, but cmd/mw-cp routes `serve` to legacy.Serve() so no flags
	// means byte-identical legacy behaviour.
	if cfg.EnableV21Activation {
		activationOpts, reconciler, err := wireActivation(cfg, database, authenticator, &routes)
		if err != nil {
			_ = store.Close()
			return nil, err
		}
		opts = activationOpts
		caddyReconciler = reconciler
	}

	srv := controlplane.NewServerWithOptions(cfg.Addr, authenticator, routes, opts)
	return &App{
		cfg:             cfg,
		store:           store,
		executor:        exec,
		auth:            authenticator,
		server:          srv,
		caddyReconciler: caddyReconciler,
	}, nil
}

// wireActivation attaches the ten activation endpoints, the Caddy ask handler,
// and the embedded SPA to the route matrix. It is only called when the master
// switch is on.
func wireActivation(cfg config.Config, database *sql.DB, authenticator auth.Authenticator, routes *[]controlplane.Route) (controlplane.ServerOptions, *controlplane.CaddyReconciler, error) {
	opts := controlplane.ServerOptions{}

	if database == nil {
		return opts, nil, errors.New("v2.1 activation requires a persistent database")
	}

	// Ent client shares the same pooled *sql.DB as the SQL setup tables.
	// db.SQLiteDialect is "sqlite" but entgo's dialect.SQLite is "sqlite3".
	entDialect := dialect.Postgres
	if cfg.DBDialect == "" || cfg.DBDialect == db.SQLiteDialect {
		entDialect = dialect.SQLite
	}
	drv := entsql.OpenDB(entDialect, database)
	entClient := ent.NewClient(ent.Driver(drv))

	sessions := auth.NewSessionManager([]byte(cfg.SessionSecret))
	setupSvc, err := auth.NewSQLSetupService(database)
	if err != nil {
		return opts, nil, fmt.Errorf("init setup service: %w", err)
	}

	// Update the route matrix with the Ent client and setup service
	*routes = controlplane.Routes(controlplane.RoutesDeps{
		Client:        entClient,
		Authenticator: authenticator,
		SetupService:  setupSvc,
		Flags: config.ActivationFlags{
			V21Enabled:          cfg.EnableV21Activation,
			DynamicCaddyEnabled: cfg.EnableDynamicCaddy,
			MWUIEmbeddedEnabled: cfg.EnableMWUIEmbedded,
		},
	})

	// Caddy ask: when dynamic caddy is off, keep the permissive placeholder in
	// DefaultRoutes(). When on, use the real DB-backed fail-closed handler.
	var caddyReconciler *controlplane.CaddyReconciler
	if cfg.EnableDynamicCaddy {
		opts.CaddyAskHandler = controlplane.NewCaddyAskHandler(controlplane.CaddyAskDependencies{
			Lookup:   controlplane.EntCaddyLookup{Client: entClient},
			Client:   entClient,
			Subnet:   cfg.ControlSubnet,
			Now:      time.Now,
			Fallback: nil,
		})
		// Instantiate and wire CaddyReconciler so /api/health uses live reconciliation
		// and domain status changes (verify/revoke) trigger Caddy route updates.
		caddyReconciler = controlplane.NewCaddyReconciler(entClient, cfg.CaddyAdminURL)
		if strings.TrimSpace(cfg.CaddyAdminURL) != "" {
			rCtx, rCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = caddyReconciler.ReconcileOnce(rCtx)
			rCancel()
		}
	}

	// Append or replace the activation endpoints registered by the handler implementation.
	if activationRoutes := controlplane.BuildActivationRoutes(controlplane.ActivationDeps{
		Client:        entClient,
		DB:            database,
		Authenticator: authenticator,
		Sessions:      sessions,
		Setup:         setupSvc,
		Flags: controlplane.ActivationFlags{
			V21Enabled:          cfg.EnableV21Activation,
			DynamicCaddyEnabled: cfg.EnableDynamicCaddy,
			MWUIEmbeddedEnabled: cfg.EnableMWUIEmbedded,
		},
		Version:         version,
		BuildDate:       buildDate,
		StartedAt:       time.Now().UTC(),
		CaddyAdminURL:   cfg.CaddyAdminURL,
		CaddyReconciler: caddyReconciler,
	}); len(activationRoutes) > 0 {
		for _, ar := range activationRoutes {
			replaced := false
			for i := range *routes {
				if (*routes)[i].Pattern == ar.Pattern {
					(*routes)[i] = ar
					replaced = true
					break
				}
			}
			if !replaced {
				*routes = append(*routes, ar)
			}
		}
	}

	// Embedded SPA: register only when both the master and UI flags are on.
	if cfg.EnableMWUIEmbedded {
		opts.SPAHandler = ui.SPAHandler()
	} else if cfg.LegacyUIFallback {
		// No embedded SPA: "/" returns 404 unless a legacy HTML fallback is configured.
		// The legacy console is the pre-React vanilla console shipped with v1.x
		// (ui/legacy/index.html), embedded in the same binary for rollback.
		opts.LegacyFallback = legacyFallbackHandler()
	}

	return opts, caddyReconciler, nil
}

// legacyFallbackHandler serves the embedded legacy console verbatim as a
// best-effort rollback when MW_LEGACY_UI_FALLBACK is enabled. It never sets
// immutable caching headers.
func legacyFallbackHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		body := ui.LegacyIndexHTML()
		if len(body) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
	})
}

// Run starts the control plane HTTP server and blocks until ctx is canceled.
func (a *App) Run(ctx context.Context) error {
	reconcileCtx, cancelReconcile := context.WithCancel(ctx)
	defer cancelReconcile()
	if a.caddyReconciler != nil && strings.TrimSpace(a.cfg.CaddyAdminURL) != "" {
		go func() {
			_ = a.caddyReconciler.ReconcileOnce(reconcileCtx)
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-reconcileCtx.Done():
					return
				case <-ticker.C:
					_ = a.caddyReconciler.ReconcileOnce(reconcileCtx)
				}
			}
		}()
	}

	errCh := make(chan error, 1)
	go func() {
		if err := a.server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		return a.Shutdown(context.Background())
	case err := <-errCh:
		_ = a.Shutdown(context.Background())
		return err
	}
}
