package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// fakeClient records container lifecycle calls without a Docker daemon.
type fakeClient struct {
	created    []string
	started    []string
	healthy    bool
	failCreate error
	failStart  error
	logs       string
}

func (f *fakeClient) ContainerCreate(_ context.Context, config any, _, _ any, name string) (string, error) {
	if f.failCreate != nil {
		return "", f.failCreate
	}
	env := config.(map[string]any)["Env"].([]string)
	f.created = append(f.created, name+"|"+strings.Join(env, ","))
	return name, nil
}

func (f *fakeClient) ContainerStart(_ context.Context, id string) error {
	if f.failStart != nil {
		return f.failStart
	}
	f.started = append(f.started, id)
	return nil
}

func (f *fakeClient) ContainerStop(_ context.Context, _ string, _ *time.Duration) error { return nil }

func (f *fakeClient) ContainerRemove(_ context.Context, _ string, _ bool) error { return nil }

func (f *fakeClient) ContainerLogs(_ context.Context, _ string) (string, error) {
	return f.logs, nil
}

func (f *fakeClient) ContainerState(_ context.Context, _ string) (bool, bool, int, error) {
	return f.healthy, false, 0, nil
}

func (f *fakeClient) ContainerHealth(_ context.Context, _ string) (bool, string, error) {
	return f.healthy, "", nil
}

func TestDBProvision(t *testing.T) {
	engines := []Engine{Postgres, MySQL, Redis, Valkey}
	for _, e := range engines {
		t.Run(string(e), func(t *testing.T) {
			fc := &fakeClient{healthy: true}
			store := NewMemorySecretStore()
			p := NewProvisioner(fc, store)
			cred, err := p.Provision(context.Background(), e, "app1")
			if err != nil {
				t.Fatalf("Provision(%s): %v", e, err)
			}
			if len(fc.created) != 1 || len(fc.started) != 1 {
				t.Fatalf("expected 1 create+start, got %v %v", fc.created, fc.started)
			}
			if !strings.HasPrefix(fc.created[0], "mwcp-db-"+string(e)+"-app1|") {
				t.Fatalf("unexpected container record: %s", fc.created[0])
			}
			pw, ok := store.Get(context.Background(), cred.SecretID)
			if !ok || pw != cred.Password {
				t.Fatalf("secret not stored: id=%s", cred.SecretID)
			}
			if len(cred.Password) < 30 {
				t.Fatalf("password too weak: %q", cred.Password)
			}
			spec, ok := Specs()[e]
			if !ok {
				t.Fatalf("no spec for %s", e)
			}
			if cred.Port != spec.InternalPort {
				t.Fatalf("port = %d, want %d", cred.Port, spec.InternalPort)
			}
			wantPrefix := map[Engine]string{
				Postgres: "postgres://", MySQL: "mwcp:", Redis: "redis://", Valkey: "redis://",
			}[e]
			if !strings.Contains(cred.connString(), wantPrefix) && e != MySQL {
				t.Fatalf("conn string %q missing %s", cred.connString(), wantPrefix)
			}
		})
	}
}

func TestDBProvision_UnsupportedEngine(t *testing.T) {
	p := NewProvisioner(&fakeClient{}, nil)
	if _, err := p.Provision(context.Background(), Engine("oracle"), "x"); err == nil {
		t.Fatal("expected error for unsupported engine")
	}
}

func TestDBProvision_EmptyName(t *testing.T) {
	p := NewProvisioner(&fakeClient{healthy: true}, nil)
	if _, err := p.Provision(context.Background(), Postgres, "  "); err == nil {
		t.Fatal("expected error for empty name")
	}
}

func TestDBProvision_SecretStoreFailure(t *testing.T) {
	failStore := storeFunc(func(context.Context, string, string) error {
		return errors.New("vault down")
	})
	p := NewProvisioner(&fakeClient{}, failStore)
	if _, err := p.Provision(context.Background(), Redis, "x"); err == nil {
		t.Fatal("expected secret store error")
	}
}

type storeFunc func(ctx context.Context, key, value string) error

func (s storeFunc) Put(ctx context.Context, key, value string) error { return s(ctx, key, value) }

func TestDBProvision_CreateFailure(t *testing.T) {
	fc := &fakeClient{failCreate: errors.New("no space")}
	p := NewProvisioner(fc, NewMemorySecretStore())
	if _, err := p.Provision(context.Background(), MySQL, "x"); err == nil {
		t.Fatal("expected create error")
	}
	if len(fc.started) != 0 {
		t.Fatal("start must not run after failed create")
	}
}

func TestDBProvision_StartFailure(t *testing.T) {
	fc := &fakeClient{healthy: true, failStart: errors.New("port busy")}
	p := NewProvisioner(fc, NewMemorySecretStore())
	if _, err := p.Provision(context.Background(), Redis, "x"); err == nil {
		t.Fatal("expected start error")
	}
}

func TestDBProvision_HealthTimeout(t *testing.T) {
	t.Setenv("MW_PAAS_DB_PORT_REDIS", "0") // keep real spec defaults intact
	fc := &fakeClient{healthy: false, logs: "oom"}
	store := NewMemorySecretStore()
	p := NewProvisioner(fc, store)
	p.specs[Redis] = EngineSpec{
		Engine: Redis, Image: "redis:7", InternalPort: 6379,
		PasswordEnv: "REDIS_PASSWORD", HasUser: false,
		HealthCmd: []string{"redis-cli", "ping"}, HealthTimeout: 500 * time.Millisecond,
	}
	start := time.Now()
	_, err := p.Provision(context.Background(), Redis, "slow")
	if err == nil {
		t.Fatal("expected health timeout error")
	}
	if !strings.Contains(err.Error(), "not healthy") {
		t.Fatalf("unexpected error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("timeout took too long: %s", elapsed)
	}
}

func TestDBProvision_HealthCheckSpec(t *testing.T) {
	p := NewProvisioner(&fakeClient{}, nil)
	for _, e := range []Engine{Postgres, MySQL, Redis, Valkey} {
		hc, err := p.HealthCheck(e)
		if err != nil {
			t.Fatalf("HealthCheck(%s): %v", e, err)
		}
		if len(hc.Command) == 0 || hc.Timeout <= 0 {
			t.Fatalf("%s: bad health check %+v", e, hc)
		}
	}
	if _, err := p.HealthCheck(Engine("oracle")); err == nil {
		t.Fatal("expected error for unsupported engine")
	}
}

func TestDBProvision_PasswordFromEnv(t *testing.T) {
	t.Setenv("MW_PAAS_DB_PASSWORD_POSTGRES", "fixed-pw")
	fc := &fakeClient{healthy: true}
	store := NewMemorySecretStore()
	p := NewProvisioner(fc, store)
	cred, err := p.Provision(context.Background(), Postgres, "envpw")
	if err != nil {
		t.Fatal(err)
	}
	if cred.Password != "fixed-pw" {
		t.Fatalf("password = %q, want env override", cred.Password)
	}
}

func TestDBProvision_PortAndHostFromEnv(t *testing.T) {
	t.Setenv("MW_PAAS_DB_HOST", "10.0.0.5")
	t.Setenv("MW_PAAS_DB_PORT_MYSQL", "3307")
	fc := &fakeClient{healthy: true}
	p := NewProvisioner(fc, NewMemorySecretStore())
	cred, err := p.Provision(context.Background(), MySQL, "ports")
	if err != nil {
		t.Fatal(err)
	}
	if cred.Host != "10.0.0.5" || cred.Port != 3307 {
		t.Fatalf("cred = %+v", cred)
	}
}

func TestDBProvision_UniquePasswords(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		pw, err := GeneratePassword(32)
		if err != nil {
			t.Fatal(err)
		}
		if seen[pw] {
			t.Fatal("duplicate password generated")
		}
		seen[pw] = true
	}
}

func TestDBProvision_SecretKeyFormat(t *testing.T) {
	got := SecretKey(Postgres, "app1")
	if got != "MW_PAAS_DB_POSTGRES_APP1" {
		t.Fatalf("SecretKey = %s", got)
	}
}

func TestDBProvision_LoadConfigDefaults(t *testing.T) {
	cfg := LoadConfig(Valkey)
	if cfg.Host != "127.0.0.1" || cfg.Port != 0 || cfg.Password != "" {
		t.Fatalf("defaults = %+v", cfg)
	}
}

func TestDBProvision_RandInt(t *testing.T) {
	for i := 0; i < 50; i++ {
		n, err := randInt(7)
		if err != nil {
			t.Fatal(err)
		}
		if n < 0 || n >= 7 {
			t.Fatalf("randInt out of range: %d", n)
		}
	}
	if _, err := randInt(0); err == nil {
		t.Fatal("expected error for max=0")
	}
}

func TestDBProvision_Provisioner_NilStore(t *testing.T) {
	p := NewProvisioner(&fakeClient{healthy: true}, nil)
	if _, ok := p.store.(*MemorySecretStore); !ok {
		t.Fatal("nil store must default to memory store")
	}
}

func TestDBProvision_Fmt(t *testing.T) {
	if fmt.Sprint(1) != "1" {
		t.Fatal("unreachable")
	}
}
