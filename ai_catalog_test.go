package legacy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeAICatalog(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "catalog.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write catalog: %v", err)
	}
	return path
}

// aiSafeCatalog is the reference catalog: a free alias backed only by
// free-eligible deployments, and paid aliases for everything else.
const aiSafeCatalog = `{
  "deployments": [
    {"alias": "mw-free",    "provider": "openrouter", "model": "free-model:free",  "free_eligible": true,  "tags": ["free"]},
    {"alias": "mw-free",    "provider": "groq",       "model": "free-model",       "free_eligible": true},
    {"alias": "mw-auto",    "provider": "gemini",     "model": "paid-model",       "free_eligible": false},
    {"alias": "mw-fast",    "provider": "groq",       "model": "free-model",       "free_eligible": true,  "tags": ["fast"]},
    {"alias": "mw-general", "provider": "gemini",     "model": "paid-model",       "free_eligible": false},
    {"alias": "mw-code",    "provider": "openrouter", "model": "coder-model",      "free_eligible": false},
    {"alias": "mw-reason",  "provider": "openrouter", "model": "reason-model",     "free_eligible": false}
  ],
  "fallbacks": {"mw-auto": ["mw-free"]},
  "keys": {
    "openrouter": "AI_TEST_FREE_KEY",
    "groq": "AI_TEST_FREE_KEY",
    "gemini": "AI_TEST_PAID_KEY"
  }
}`

// CP and the runtime must agree on which provider names are valid. Otherwise
// CP reports a healthy plane that the runtime refuses to start.
func TestUnsupportedProviderIsRejected(t *testing.T) {
	raw := strings.Replace(aiSafeCatalog, `"provider": "gemini"`, `"provider": "not-a-bifrost-provider"`, 1)
	if _, err := loadAICatalog(writeAICatalog(t, raw)); err == nil {
		t.Fatal("expected an unsupported deployment provider to be rejected")
	} else if !strings.Contains(err.Error(), "not-a-bifrost-provider") {
		t.Fatalf("error should name the provider, got %v", err)
	}

	raw = strings.Replace(aiSafeCatalog, `"keys": {`, `"keys": {"imaginary": "AI_TEST_KEY",`, 1)
	if _, err := loadAICatalog(writeAICatalog(t, raw)); err == nil {
		t.Fatal("expected an unsupported key provider to be rejected")
	}
}

func TestParseAICatalogExtractsAliasesAndProviders(t *testing.T) {
	catalog, err := loadAICatalog(writeAICatalog(t, aiSafeCatalog))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, want := len(catalog.aliases()), 6; got != want {
		t.Fatalf("aliases = %d, want %d", got, want)
	}
	if free := catalog.deploymentsFor(aiFreeAlias); len(free) != 2 {
		t.Fatalf("mw-free deployments = %d, want 2", len(free))
	}
	if !catalog.deploymentsFor(aiFreeAlias)[0].FreeEligible {
		t.Fatal("free deployment must be marked free-eligible")
	}
	providers := catalog.providers()
	if strings.Join(providers, ",") != "gemini,groq,openrouter" {
		t.Fatalf("providers = %v", providers)
	}
	// The credential env var is resolved per provider, not per deployment.
	if got := catalog.deploymentsFor("mw-code")[0].APIKeyEnv; got != "AI_TEST_FREE_KEY" {
		t.Fatalf("APIKeyEnv = %q", got)
	}
}

func TestPaidModelInsideFreeAliasIsRejected(t *testing.T) {
	config := strings.Replace(aiSafeCatalog,
		`"model": "free-model",       "free_eligible": true`,
		`"model": "free-model",       "free_eligible": false`, 1)
	_, err := loadAICatalog(writeAICatalog(t, config))
	var unsafe *aiUnsafeFreeError
	if !errors.As(err, &unsafe) {
		t.Fatalf("expected aiUnsafeFreeError, got %v", err)
	}
	if !strings.Contains(err.Error(), "non-free deployments") {
		t.Fatalf("unexpected message: %v", err)
	}
}

func TestPaidFallbackFromFreeAliasIsRejected(t *testing.T) {
	config := strings.Replace(aiSafeCatalog,
		`"fallbacks": {"mw-auto": ["mw-free"]}`,
		`"fallbacks": {"mw-auto": ["mw-free"], "mw-free": ["mw-general"]}`, 1)
	_, err := loadAICatalog(writeAICatalog(t, config))
	var unsafe *aiUnsafeFreeError
	if !errors.As(err, &unsafe) {
		t.Fatalf("expected aiUnsafeFreeError, got %v", err)
	}
	if !strings.Contains(err.Error(), "fall back to non-free") {
		t.Fatalf("unexpected message: %v", err)
	}
}

func TestFreeFallbackToAnotherFreeAliasIsAllowed(t *testing.T) {
	config := strings.Replace(aiSafeCatalog,
		`"fallbacks": {"mw-auto": ["mw-free"]}`,
		`"fallbacks": {"mw-auto": ["mw-free"], "mw-free": ["mw-fast"]}`, 1)
	catalog, err := loadAICatalog(writeAICatalog(t, config))
	if err != nil {
		t.Fatalf("free fallback must be allowed: %v", err)
	}
	if len(catalog.unsafeFreeFallbacks()) != 0 {
		t.Fatal("no unsafe fallback expected")
	}
}

func TestFallbackCycleTerminates(t *testing.T) {
	config := strings.Replace(aiSafeCatalog,
		`"fallbacks": {"mw-auto": ["mw-free"]}`,
		`"fallbacks": {"mw-auto": ["mw-free"], "mw-free": ["mw-fast"], "mw-fast": ["mw-free"]}`, 1)
	catalog, err := loadAICatalog(writeAICatalog(t, config))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(catalog.unsafeFreeFallbacks()) != 0 {
		t.Fatal("cycle between free aliases must be safe")
	}
}

func TestMissingRequiredAliasIsRejected(t *testing.T) {
	config := strings.Replace(aiSafeCatalog, `"alias": "mw-reason"`, `"alias": "mw-other"`, 1)
	_, err := loadAICatalog(writeAICatalog(t, config))
	if err == nil || !strings.Contains(err.Error(), "required alias") {
		t.Fatalf("expected missing alias error, got %v", err)
	}
}

func TestMissingCatalogFileIsRejected(t *testing.T) {
	_, err := loadAICatalog(filepath.Join(t.TempDir(), "absent.json"))
	if err == nil || !strings.Contains(err.Error(), "cannot read AI catalog") {
		t.Fatalf("expected read error, got %v", err)
	}
}

func TestUnsetCatalogPathIsRejected(t *testing.T) {
	if _, err := loadAICatalog("  "); err == nil {
		t.Fatal("an empty catalog path must be rejected")
	}
}

func TestResolveAliasAndDirectModel(t *testing.T) {
	catalog, err := loadAICatalog(writeAICatalog(t, aiSafeCatalog))
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	free, err := catalog.resolve(aiFreeAlias)
	if err != nil {
		t.Fatalf("resolve mw-free: %v", err)
	}
	if !free.FreeOnly || free.Strategy != aiStrategyFree {
		t.Fatalf("mw-free must resolve as free-only, got %+v", free)
	}
	for _, deployment := range free.Deployments {
		if !deployment.FreeEligible {
			t.Fatalf("free resolution returned paid model %q", deployment.Model)
		}
	}

	direct, err := catalog.resolve("coder-model")
	if err != nil {
		t.Fatalf("resolve direct model: %v", err)
	}
	if direct.Alias != "" || direct.Strategy != "direct" {
		t.Fatalf("unexpected direct resolution: %+v", direct)
	}

	if _, err := catalog.resolve("mw-does-not-exist"); !errors.Is(err, errAIUnknownModel) {
		t.Fatalf("expected unknown model error, got %v", err)
	}
	if _, err := catalog.resolve("not-in-catalog"); !errors.Is(err, errAIUnknownModel) {
		t.Fatalf("direct model must exist in the catalog, got %v", err)
	}
}

func TestFreeCapacityReflectsCredentialPresence(t *testing.T) {
	t.Setenv("AI_TEST_FREE_KEY", "")
	catalog, err := loadAICatalog(writeAICatalog(t, aiSafeCatalog))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if catalog.freeCapacityAvailable() {
		t.Fatal("free capacity must be false without credentials")
	}
	if len(catalog.Warnings) == 0 {
		t.Fatal("missing credentials should produce a warning")
	}

	t.Setenv("AI_TEST_FREE_KEY", "test-key-value")
	catalog, err = loadAICatalog(writeAICatalog(t, aiSafeCatalog))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !catalog.freeCapacityAvailable() {
		t.Fatal("free capacity must be true once a credential is present")
	}
}

func TestCredentialValuesAreNeverExposed(t *testing.T) {
	t.Setenv("AI_TEST_FREE_KEY", "sk-should-never-appear")
	catalog, err := loadAICatalog(writeAICatalog(t, aiSafeCatalog))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, deployment := range catalog.Deployments {
		if strings.Contains(deployment.APIKeyEnv, "sk-should-never-appear") {
			t.Fatal("catalog must store only the env var name, never the value")
		}
	}
}
