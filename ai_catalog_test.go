package legacy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeAIConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "litellm.config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

const aiSafeConfig = `
model_list:
  - model_name: mw-free
    litellm_params: {model: openrouter/free-model:free, api_key: os.environ/AI_TEST_FREE_KEY}
    model_info: {mw_free_eligible: true, tags: [free]}
  - model_name: mw-free
    litellm_params: {model: groq/free-model, api_key: os.environ/AI_TEST_FREE_KEY}
    model_info: {mw_free_eligible: true}
  - model_name: mw-auto
    litellm_params: {model: gemini/paid-model, api_key: os.environ/AI_TEST_PAID_KEY}
    model_info: {mw_free_eligible: false}
  - model_name: mw-fast
    litellm_params: {model: groq/free-model, api_key: os.environ/AI_TEST_FREE_KEY}
    model_info: {mw_free_eligible: true, tags: [fast]}
  - model_name: mw-general
    litellm_params: {model: gemini/paid-model, api_key: os.environ/AI_TEST_PAID_KEY}
    model_info: {mw_free_eligible: false}
  - model_name: mw-code
    litellm_params: {model: openrouter/coder-model, api_key: os.environ/AI_TEST_PAID_KEY}
    model_info: {mw_free_eligible: false}
  - model_name: mw-reason
    litellm_params: {model: openrouter/reason-model, api_key: os.environ/AI_TEST_PAID_KEY}
    model_info: {mw_free_eligible: false}
router_settings:
  fallbacks:
    - mw-auto: [mw-free]
`

func TestParseAICatalogExtractsAliasesAndProviders(t *testing.T) {
	catalog, err := loadAICatalog(writeAIConfig(t, aiSafeConfig))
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
}

func TestPaidModelInsideFreeAliasIsRejected(t *testing.T) {
	config := strings.Replace(aiSafeConfig,
		"    model_info: {mw_free_eligible: true}\n  - model_name: mw-auto",
		"    model_info: {mw_free_eligible: false}\n  - model_name: mw-auto", 1)
	_, err := loadAICatalog(writeAIConfig(t, config))
	var unsafe *aiUnsafeFreeError
	if !errors.As(err, &unsafe) {
		t.Fatalf("expected aiUnsafeFreeError, got %v", err)
	}
	if !strings.Contains(err.Error(), "non-free deployments") {
		t.Fatalf("unexpected message: %v", err)
	}
}

func TestPaidFallbackFromFreeAliasIsRejected(t *testing.T) {
	config := aiSafeConfig + "    - mw-free: [mw-general]\n"
	_, err := loadAICatalog(writeAIConfig(t, config))
	var unsafe *aiUnsafeFreeError
	if !errors.As(err, &unsafe) {
		t.Fatalf("expected aiUnsafeFreeError, got %v", err)
	}
	if !strings.Contains(err.Error(), "fall back to non-free") {
		t.Fatalf("unexpected message: %v", err)
	}
}

func TestFreeFallbackToAnotherFreeAliasIsAllowed(t *testing.T) {
	config := aiSafeConfig +
		"    - mw-free: [mw-fast]\n"
	catalog, err := loadAICatalog(writeAIConfig(t, config))
	if err != nil {
		t.Fatalf("free fallback must be allowed: %v", err)
	}
	if len(catalog.unsafeFreeFallbacks()) != 0 {
		t.Fatal("no unsafe fallback expected")
	}
}

func TestFallbackCycleTerminates(t *testing.T) {
	config := aiSafeConfig + "    - mw-free: [mw-fast]\n    - mw-fast: [mw-free]\n"
	catalog, err := loadAICatalog(writeAIConfig(t, config))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(catalog.unsafeFreeFallbacks()) != 0 {
		t.Fatal("cycle between free aliases must be safe")
	}
}

func TestMissingRequiredAliasIsRejected(t *testing.T) {
	config := strings.Replace(aiSafeConfig, "  - model_name: mw-reason", "  - model_name: mw-other", 1)
	_, err := loadAICatalog(writeAIConfig(t, config))
	if err == nil || !strings.Contains(err.Error(), "required alias") {
		t.Fatalf("expected missing alias error, got %v", err)
	}
}

func TestMissingConfigFileIsRejected(t *testing.T) {
	_, err := loadAICatalog(filepath.Join(t.TempDir(), "absent.yaml"))
	if err == nil || !strings.Contains(err.Error(), "cannot read AI config") {
		t.Fatalf("expected read error, got %v", err)
	}
}

func TestResolveAliasAndDirectModel(t *testing.T) {
	catalog, err := loadAICatalog(writeAIConfig(t, aiSafeConfig))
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

	direct, err := catalog.resolve("openrouter/coder-model")
	if err != nil {
		t.Fatalf("resolve direct model: %v", err)
	}
	if direct.Alias != "" || direct.Strategy != "direct" {
		t.Fatalf("unexpected direct resolution: %+v", direct)
	}

	if _, err := catalog.resolve("mw-does-not-exist"); !errors.Is(err, errAIUnknownModel) {
		t.Fatalf("expected unknown model error, got %v", err)
	}
	if _, err := catalog.resolve("openrouter/not-in-catalog"); !errors.Is(err, errAIUnknownModel) {
		t.Fatalf("direct model must exist in the catalog, got %v", err)
	}
}

func TestFreeCapacityReflectsCredentialPresence(t *testing.T) {
	t.Setenv("AI_TEST_FREE_KEY", "")
	catalog, err := loadAICatalog(writeAIConfig(t, aiSafeConfig))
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
	catalog, err = loadAICatalog(writeAIConfig(t, aiSafeConfig))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !catalog.freeCapacityAvailable() {
		t.Fatal("free capacity must be true once a credential is present")
	}
}

func TestCredentialValuesAreNeverExposed(t *testing.T) {
	t.Setenv("AI_TEST_FREE_KEY", "sk-should-never-appear")
	catalog, err := loadAICatalog(writeAIConfig(t, aiSafeConfig))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, deployment := range catalog.Deployments {
		if strings.Contains(deployment.APIKeyEnv, "sk-should-never-appear") {
			t.Fatal("catalog must store only the env var name, never the value")
		}
	}
}
