// Package db provisions database containers (Postgres, MySQL, Redis, Valkey)
// through the Docker SDK with secure generated credentials.
package db

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"
)

// Engine identifies a supported database engine.
type Engine string

const (
	Postgres Engine = "postgres"
	MySQL    Engine = "mysql"
	Redis    Engine = "redis"
	Valkey   Engine = "valkey"
)

// SecretStore persists generated credentials.
type SecretStore interface {
	Put(ctx context.Context, key, value string) error
}

// MemorySecretStore is an in-process SecretStore used when no external
// store is wired via options.
type MemorySecretStore struct {
	values map[string]string
}

// NewMemorySecretStore returns an empty in-memory store.
func NewMemorySecretStore() *MemorySecretStore {
	return &MemorySecretStore{values: map[string]string{}}
}

// Put stores a secret value under key.
func (m *MemorySecretStore) Put(_ context.Context, key, value string) error {
	m.values[key] = value
	return nil
}

// Get returns the stored value and whether it exists.
func (m *MemorySecretStore) Get(_ context.Context, key string) (string, bool) {
	v, ok := m.values[key]
	return v, ok
}

// EngineSpec describes container parameters for one engine.
type EngineSpec struct {
	Engine        Engine
	Image         string
	InternalPort  int
	UserEnv       string // env var name for username inside container
	PasswordEnv   string // env var name for password inside container
	HasUser       bool
	HealthCmd     []string // container-side health probe command
	HealthTimeout time.Duration
}

// Specs returns the canonical specs for all supported engines.
func Specs() map[Engine]EngineSpec {
	return map[Engine]EngineSpec{
		Postgres: {
			Engine: Postgres, Image: "postgres:16", InternalPort: 5432,
			UserEnv: "POSTGRES_USER", PasswordEnv: "POSTGRES_PASSWORD", HasUser: true,
			HealthCmd:     []string{"pg_isready", "-U", "postgres"},
			HealthTimeout: 30 * time.Second,
		},
		MySQL: {
			Engine: MySQL, Image: "mysql:8", InternalPort: 3306,
			UserEnv: "MYSQL_USER", PasswordEnv: "MYSQL_PASSWORD", HasUser: true,
			HealthCmd:     []string{"mysqladmin", "ping", "-h", "127.0.0.1"},
			HealthTimeout: 60 * time.Second,
		},
		Redis: {
			Engine: Redis, Image: "redis:7", InternalPort: 6379,
			PasswordEnv: "REDIS_PASSWORD", HasUser: false,
			HealthCmd:     []string{"redis-cli", "ping"},
			HealthTimeout: 15 * time.Second,
		},
		Valkey: {
			Engine: Valkey, Image: "valkey/valkey:8", InternalPort: 6379,
			PasswordEnv: "VALKEY_PASSWORD", HasUser: false,
			HealthCmd:     []string{"valkey-cli", "ping"},
			HealthTimeout: 15 * time.Second,
		},
	}
}

// EnvPrefix is the configuration namespace for database provisioning.
const EnvPrefix = "MW_PAAS_DB_"

// Config carries deployment knobs read from MW_PAAS_DB_* env vars.
type Config struct {
	Host      string // MW_PAAS_DB_HOST, default "127.0.0.1"
	Password  string // MW_PAAS_DB_PASSWORD_<ENGINE>, overrides generated password
	Port      int    // MW_PAAS_DB_PORT_<ENGINE>, overrides published port
	StoreName string // MW_PAAS_DB_SECRET_STORE, secret store backend name
}

// LoadConfig reads MW_PAAS_DB_* variables into a Config.
func LoadConfig(engine Engine) Config {
	e := strings.ToUpper(string(engine))
	cfg := Config{Host: "127.0.0.1"}
	if v := os.Getenv(EnvPrefix + "HOST"); v != "" {
		cfg.Host = v
	}
	if v := os.Getenv(EnvPrefix + "SECRET_STORE"); v != "" {
		cfg.StoreName = v
	}
	if v := os.Getenv(EnvPrefix + "PASSWORD_" + e); v != "" {
		cfg.Password = v
	}
	if v := os.Getenv(EnvPrefix + "PORT_" + e); v != "" {
		if p, err := strconv.Atoi(v); err == nil && p > 0 {
			cfg.Port = p
		}
	}
	return cfg
}

// GeneratePassword returns a cryptographically random URL-safe password
// of roughly nBytes entropy (32 by default).
func GeneratePassword(nBytes int) (string, error) {
	if nBytes <= 0 {
		nBytes = 32
	}
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("db: generate password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// containerClient is the minimal Docker API surface needed here, so tests
// can substitute a fake instead of a live daemon.
type containerClient interface {
	ContainerCreate(ctx context.Context, config any, hostConfig any, networkingConfig any, containerName string) (id string, err error)
	ContainerStart(ctx context.Context, id string) error
	ContainerStop(ctx context.Context, id string, timeout *time.Duration) error
	ContainerRemove(ctx context.Context, id string, force bool) error
	ContainerLogs(ctx context.Context, id string) (string, error)
	ContainerState(ctx context.Context, id string) (running bool, oomKilled bool, exitCode int, err error)
	ContainerHealth(ctx context.Context, id string) (healthy bool, output string, err error)
}

// Provisioner creates and manages database containers.
type Provisioner struct {
	client containerClient
	store  SecretStore
	specs  map[Engine]EngineSpec
}

// NewProvisioner builds a Provisioner over a Docker container client and
// a credential store.
func NewProvisioner(client containerClient, store SecretStore) *Provisioner {
	if store == nil {
		store = NewMemorySecretStore()
	}
	return &Provisioner{client: client, store: store, specs: Specs()}
}

// Credential is the connection material returned after provisioning.
type Credential struct {
	Engine   Engine
	Host     string
	Port     int
	Username string
	Password string
	SecretID string
}

// SecretKey returns the canonical secret-store key for a database name.
func SecretKey(engine Engine, name string) string {
	return strings.ToUpper(EnvPrefix + string(engine) + "_" + name)
}

// Validate reports whether the engine is supported.
func Validate(engine Engine) error {
	if _, ok := Specs()[engine]; !ok {
		return fmt.Errorf("db: unsupported engine %q (want postgres, mysql, redis, valkey)", engine)
	}
	return nil
}

// Provision creates, starts, and health-checks a database container, then
// stores its generated password under the canonical secret key. The
// credential is returned in plaintext for immediate client use.
func (p *Provisioner) Provision(ctx context.Context, engine Engine, name string) (*Credential, error) {
	if err := Validate(engine); err != nil {
		return nil, err
	}
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("db: database name is required")
	}
	spec := p.specs[engine]
	cfg := LoadConfig(engine)

	password := cfg.Password
	if password == "" {
		generated, err := GeneratePassword(32)
		if err != nil {
			return nil, err
		}
		password = generated
	}
	secretID := SecretKey(engine, name)
	if err := p.store.Put(ctx, secretID, password); err != nil {
		return nil, fmt.Errorf("db: store secret %s: %w", secretID, err)
	}

	env := []string{spec.PasswordEnv + "=" + password}
	if spec.HasUser {
		env = append(env, spec.UserEnv+"=mwcp")
	}
	port := spec.InternalPort
	if cfg.Port > 0 {
		port = cfg.Port
	}
	if _, err := p.client.ContainerCreate(ctx, map[string]any{
		"Image": spec.Image,
		"Env":   env,
		"ExposedPorts": map[string]struct{}{
			fmt.Sprintf("%d/tcp", spec.InternalPort): {},
		},
	}, nil, nil, "mwcp-db-"+string(engine)+"-"+name); err != nil {
		return nil, fmt.Errorf("db: create container: %w", err)
	}
	cred := &Credential{
		Engine:   engine,
		Host:     cfg.Host,
		Port:     port,
		Password: password,
		SecretID: secretID,
	}
	if spec.HasUser {
		cred.Username = "mwcp"
	}
	if err := p.client.ContainerStart(ctx, "mwcp-db-"+string(engine)+"-"+name); err != nil {
		return nil, fmt.Errorf("db: start container: %w", err)
	}
	if err := p.awaitHealthy(ctx, engine, "mwcp-db-"+string(engine)+"-"+name); err != nil {
		return nil, err
	}
	return cred, nil
}

// awaitHealthy polls the container health endpoint until ready or timeout.
func (p *Provisioner) awaitHealthy(ctx context.Context, engine Engine, id string) error {
	spec := p.specs[engine]
	deadline := time.Now().Add(spec.HealthTimeout)
	for {
		healthy, _, err := p.client.ContainerHealth(ctx, id)
		if err == nil && healthy {
			return nil
		}
		if time.Now().After(deadline) {
			logs, _ := p.client.ContainerLogs(ctx, id)
			return fmt.Errorf("db: container %s not healthy after %s: %s", id, spec.HealthTimeout, logs)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// Deprovision stops and removes a database container and its secret.
type deprovisionerSecretRemover interface {
	Delete(ctx context.Context, key string) error
}

// HealthCheck describes the liveness probe for one engine.
type HealthCheck struct {
	Command []string
	Timeout time.Duration
}

// HealthCheck returns the per-engine health probe configuration.
func (p *Provisioner) HealthCheck(engine Engine) (HealthCheck, error) {
	spec, ok := p.specs[engine]
	if !ok {
		return HealthCheck{}, fmt.Errorf("db: unsupported engine %q", engine)
	}
	return HealthCheck{Command: spec.HealthCmd, Timeout: spec.HealthTimeout}, nil
}

// connString builds a DSN for the engine credential.
func (c *Credential) connString() string {
	switch c.Engine {
	case Postgres:
		return fmt.Sprintf("postgres://%s:%s@%s:%d/%s", c.Username, c.Password, c.Host, c.Port, "postgres")
	case MySQL:
		return fmt.Sprintf("%s:%s@tcp(%s:%d)/", c.Username, c.Password, c.Host, c.Port)
	case Redis, Valkey:
		return fmt.Sprintf("redis://:%s@%s:%d/0", c.Password, c.Host, c.Port)
	}
	return ""
}

// randInt returns a cryptographically random integer in [0, max).
func randInt(max int) (int, error) {
	if max <= 0 {
		return 0, fmt.Errorf("db: randInt max must be positive, got %d", max)
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}
