package airuntime

import (
	"errors"
	"strings"
	"testing"
)

const validCatalogJSON = `{
  "deployments": [
    {"alias": "mw-free",   "provider": "openrouter", "model": "meta-llama/llama-3.3-70b-instruct:free", "free_eligible": true},
    {"alias": "mw-auto",   "provider": "openai",     "model": "gpt-4o-mini",  "free_eligible": false},
    {"alias": "mw-fast",   "provider": "groq",       "model": "llama-3.1-8b-instant", "free_eligible": false},
    {"alias": "mw-general","provider": "openai",     "model": "gpt-4o",       "free_eligible": false},
    {"alias": "mw-code",   "provider": "anthropic",  "model": "claude-sonnet-4", "free_eligible": false},
    {"alias": "mw-reason", "provider": "gemini",     "model": "gemini-2.5-pro",  "free_eligible": false}
  ],
  "keys": {"openai": "OPENAI_API_KEY", "openrouter": "OPENROUTER_API_KEY"}
}`

// A provider name the engine has no adapter for must fail at load time in
// both CP and the runtime, not on the first request that happens to use it.
func TestParseCatalogRejectsUnsupportedProvider(t *testing.T) {
	raw := strings.Replace(validCatalogJSON, `"provider": "openai"`, `"provider": "not-a-bifrost-provider"`, 1)
	_, err := ParseCatalog([]byte(raw))
	if err == nil {
		t.Fatal("expected an error for an unsupported provider")
	}
	if !strings.Contains(err.Error(), "not-a-bifrost-provider") {
		t.Fatalf("error should name the provider, got %v", err)
	}

	// The same rule applies to a credential declaration with no deployment.
	// This is the mistake that silently leaves a provider unconfigured.
	raw = strings.Replace(validCatalogJSON,
		`"keys": {"openai": "OPENAI_API_KEY"`,
		`"keys": {"imaginary": "IMAGINARY_API_KEY", "openai": "OPENAI_API_KEY"`, 1)
	_, err = ParseCatalog([]byte(raw))
	if err == nil || !strings.Contains(err.Error(), "imaginary") {
		t.Fatalf("expected the unknown key provider to be rejected, got %v", err)
	}
}

func TestParseCatalogAcceptsValidDocument(t *testing.T) {
	catalog, err := ParseCatalog([]byte(validCatalogJSON))
	if err != nil {
		t.Fatalf("ParseCatalog: %v", err)
	}
	if got := len(catalog.Aliases()); got != len(RequiredAliases) {
		t.Fatalf("aliases = %d, want %d", got, len(RequiredAliases))
	}
}

func TestParseCatalogRequiresEveryAlias(t *testing.T) {
	raw := `{"deployments":[{"alias":"mw-auto","provider":"openai","model":"gpt-4o-mini"}]}`
	_, err := ParseCatalog([]byte(raw))
	if err == nil {
		t.Fatal("expected an error for a catalog missing required aliases")
	}
	if !strings.Contains(err.Error(), `"mw-free"`) {
		t.Fatalf("error should name the missing alias, got %v", err)
	}
}

// The core MW Free guarantee: a paid model must never sit behind the free
// alias, even if an operator writes the catalog that way.
func TestParseCatalogRejectsPaidModelOnFreeAlias(t *testing.T) {
	raw := strings.Replace(validCatalogJSON,
		`"free_eligible": true`,
		`"free_eligible": false`, 1)
	_, err := ParseCatalog([]byte(raw))
	if !errors.Is(err, ErrUnsafeFree) {
		t.Fatalf("err = %v, want ErrUnsafeFree", err)
	}
}

// A free alias that falls back to a paid alias is the same violation one hop
// away, and must be rejected just as firmly.
func TestParseCatalogRejectsPaidFallbackFromFree(t *testing.T) {
	raw := strings.Replace(validCatalogJSON, `"keys": {`,
		`"fallbacks": {"mw-free": ["mw-auto"]}, "keys": {`, 1)
	_, err := ParseCatalog([]byte(raw))
	if !errors.Is(err, ErrUnsafeFree) {
		t.Fatalf("err = %v, want ErrUnsafeFree", err)
	}
}

func TestParseCatalogRejectsEmptyDeployment(t *testing.T) {
	raw := `{"deployments":[{"alias":"mw-free","provider":"","model":"m","free_eligible":true}]}`
	if _, err := ParseCatalog([]byte(raw)); err == nil {
		t.Fatal("expected an error for a deployment without a provider")
	}
}

func TestResolveAliasAndDirectModel(t *testing.T) {
	// Resolution only offers deployments whose provider has a credential, so
	// the fixture's providers must be configured for this test to observe them.
	t.Setenv("OPENAI_API_KEY", "sk-test-openai")
	t.Setenv("OPENROUTER_API_KEY", "sk-test-openrouter")

	catalog, err := ParseCatalog([]byte(validCatalogJSON))
	if err != nil {
		t.Fatalf("ParseCatalog: %v", err)
	}

	alias, deployments, err := catalog.Resolve("mw-auto")
	if err != nil {
		t.Fatalf("Resolve alias: %v", err)
	}
	if alias != "mw-auto" || len(deployments) != 1 || deployments[0].Model != "gpt-4o-mini" {
		t.Fatalf("unexpected alias resolution: %q %+v", alias, deployments)
	}

	alias, deployments, err = catalog.Resolve("gpt-4o")
	if err != nil {
		t.Fatalf("Resolve direct: %v", err)
	}
	if alias != "" || deployments[0].Model != "gpt-4o" {
		t.Fatalf("unexpected direct resolution: %q %+v", alias, deployments)
	}
}

// A deployment whose provider has no credential must not be offered as a
// primary. Regression: with only Groq configured, mw-free resolved to the
// OpenRouter deployment first and the request failed with "provider
// openrouter is not configured" instead of falling through to Groq.
func TestResolveSkipsDeploymentsWithoutCredentials(t *testing.T) {
	raw := `{
  "deployments": [
    {"alias": "mw-free",   "provider": "openrouter", "model": "free-model",  "free_eligible": true},
    {"alias": "mw-free",   "provider": "groq",       "model": "groq-model",  "free_eligible": true},
    {"alias": "mw-auto",   "provider": "openrouter", "model": "paid-model",  "free_eligible": false},
    {"alias": "mw-auto",   "provider": "groq",       "model": "groq-model",  "free_eligible": true},
    {"alias": "mw-fast",   "provider": "groq",       "model": "groq-model",  "free_eligible": true},
    {"alias": "mw-general","provider": "groq",       "model": "groq-model",  "free_eligible": true},
    {"alias": "mw-code",   "provider": "groq",       "model": "groq-model",  "free_eligible": true},
    {"alias": "mw-reason", "provider": "groq",       "model": "groq-model",  "free_eligible": true}
  ],
  "keys": {"openrouter": "MW_TEST_UNSET_OPENROUTER_KEY", "groq": "MW_TEST_SET_GROQ_KEY"}
}`
	t.Setenv("MW_TEST_UNSET_OPENROUTER_KEY", "")
	t.Setenv("MW_TEST_SET_GROQ_KEY", "gsk-test")

	catalog, err := ParseCatalog([]byte(raw))
	if err != nil {
		t.Fatalf("ParseCatalog: %v", err)
	}

	alias, deployments, err := catalog.Resolve("mw-free")
	if err != nil {
		t.Fatalf("Resolve mw-free: %v", err)
	}
	if alias != "mw-free" {
		t.Fatalf("alias = %q, want mw-free", alias)
	}
	if len(deployments) != 1 {
		t.Fatalf("deployments = %+v, want only the configured groq deployment", deployments)
	}
	if deployments[0].Provider != "groq" {
		t.Fatalf("primary provider = %q, want groq", deployments[0].Provider)
	}

	// Catalog order is still the author's priority among configured providers.
	_, auto, err := catalog.Resolve("mw-auto")
	if err != nil {
		t.Fatalf("Resolve mw-auto: %v", err)
	}
	if len(auto) != 1 || auto[0].Provider != "groq" {
		t.Fatalf("mw-auto = %+v, want the groq deployment only", auto)
	}
}

// Every provider for a name is unconfigured: the name is known, but nothing can
// serve it. Callers turn this into a 503, so it must not be an error and must
// not be a slice the caller can index.
func TestResolveReturnsEmptyWhenNoProviderIsConfigured(t *testing.T) {
	t.Setenv("MW_TEST_UNSET_OPENROUTER_KEY", "")
	catalog, err := ParseCatalog([]byte(validCatalogJSON))
	if err != nil {
		t.Fatalf("ParseCatalog: %v", err)
	}
	catalog.Keys["openrouter"] = "MW_TEST_UNSET_OPENROUTER_KEY"
	catalog.Keys["openai"] = "MW_TEST_UNSET_OPENAI_KEY"
	t.Setenv("MW_TEST_UNSET_OPENAI_KEY", "")

	alias, deployments, err := catalog.Resolve("mw-auto")
	if err != nil {
		t.Fatalf("a known alias with no configured provider must not be an error: %v", err)
	}
	if alias != "mw-auto" {
		t.Fatalf("alias = %q, want mw-auto", alias)
	}
	if len(deployments) != 0 {
		t.Fatalf("deployments = %+v, want none", deployments)
	}
}

func TestResolveUnknownModelIsRejected(t *testing.T) {
	catalog, err := ParseCatalog([]byte(validCatalogJSON))
	if err != nil {
		t.Fatalf("ParseCatalog: %v", err)
	}
	if _, _, err := catalog.Resolve("gpt-5-imaginary"); err == nil {
		t.Fatal("expected an error for an unknown model")
	}
	if _, _, err := catalog.Resolve("  "); err == nil {
		t.Fatal("expected an error for an empty model")
	}
}

// Free capacity depends on credentials being present, so an operator who
// declares a free model but never sets its key gets a clear refusal instead of
// a paid fallback.
func TestFreeCapacityRequiresConfiguredCredential(t *testing.T) {
	t.Setenv("MW_TEST_OPENROUTER_KEY", "")
	catalog, err := ParseCatalog([]byte(validCatalogJSON))
	if err != nil {
		t.Fatalf("ParseCatalog: %v", err)
	}
	catalog.Keys["openrouter"] = "MW_TEST_OPENROUTER_KEY"

	if catalog.FreeCapacity() {
		t.Fatal("free capacity must be false without a credential")
	}

	t.Setenv("MW_TEST_OPENROUTER_KEY", "sk-test")
	if !catalog.FreeCapacity() {
		t.Fatal("free capacity must be true once the credential is set")
	}
}

func TestNewAccountSkipsProvidersWithoutCredentials(t *testing.T) {
	t.Setenv("MW_TEST_OPENAI_KEY", "sk-test")
	t.Setenv("MW_TEST_OPENROUTER_KEY", "")

	catalog, err := ParseCatalog([]byte(validCatalogJSON))
	if err != nil {
		t.Fatalf("ParseCatalog: %v", err)
	}
	catalog.Keys = map[string]string{
		"openai":     "MW_TEST_OPENAI_KEY",
		"openrouter": "MW_TEST_OPENROUTER_KEY",
	}

	acc := newAccount(catalog)
	providers := acc.ActiveProviders()
	if len(providers) != 1 || providers[0] != "openai" {
		t.Fatalf("active providers = %v, want [openai]", providers)
	}

	keys, err := acc.GetKeysForProvider(t.Context(), "openai")
	if err != nil {
		t.Fatalf("GetKeysForProvider: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("keys = %d, want 1", len(keys))
	}
	if got := keys[0].Models; len(got) != 2 {
		t.Fatalf("key models = %v, want the two openai deployments", got)
	}
}

func TestNewAccountRejectsUnconfiguredProvider(t *testing.T) {
	catalog, err := ParseCatalog([]byte(validCatalogJSON))
	if err != nil {
		t.Fatalf("ParseCatalog: %v", err)
	}
	acc := newAccount(catalog)
	if _, err := acc.GetKeysForProvider(t.Context(), "anthropic"); err == nil {
		t.Fatal("expected an error for a provider without credentials")
	}
}

func TestBaseURLOverrideOptsIntoPrivateNetwork(t *testing.T) {
	t.Setenv("MW_TEST_VLLM_KEY", "local")

	catalog := &Catalog{
		Deployments: []Deployment{{Alias: "mw-auto", Provider: "vllm", Model: "qwen"}},
		Keys:        map[string]string{"vllm": "MW_TEST_VLLM_KEY"},
		BaseURLs:    map[string]string{"vllm": "http://10.0.0.5:8000"},
	}
	acc := newAccount(catalog)
	config, err := acc.GetConfigForProvider("vllm")
	if err != nil {
		t.Fatalf("GetConfigForProvider: %v", err)
	}
	if config.NetworkConfig.BaseURL != "http://10.0.0.5:8000" {
		t.Fatalf("base URL = %q", config.NetworkConfig.BaseURL)
	}
	if !config.NetworkConfig.AllowPrivateNetwork {
		t.Fatal("a self-hosted base URL must opt into private network access")
	}
}

func TestIsLoopback(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "localhost", "::1", "[::1]"} {
		if !isLoopback(host) {
			t.Fatalf("%q must be loopback", host)
		}
	}
	for _, host := range []string{"0.0.0.0", "10.0.0.1", "example.com", ""} {
		if isLoopback(host) {
			t.Fatalf("%q must not be loopback", host)
		}
	}
}
