package airuntime

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
)

// account adapts an MW catalog to Bifrost's provider account interface.
//
// Bifrost asks for configured providers, the keys for one provider, and that
// provider's config. MW CP already decided which deployments exist and which
// providers have credentials, so this is a projection of the catalog, not a
// second policy layer.
type account struct {
	catalog *Catalog

	// keysByProvider is built once: for each provider, the models the catalog
	// allows on that provider's key.
	keysByProvider map[string][]schemas.Key
	providers      []schemas.ModelProvider
}

// newAccount builds the Bifrost account view of a catalog.
//
// Only providers whose key environment variable is set become active. A
// provider without credentials is omitted entirely, so Bifrost never selects it
// and a request fails with a clear "no key" error instead of an auth error from
// an upstream the operator forgot to configure.
func newAccount(catalog *Catalog) *account {
	a := &account{
		catalog:        catalog,
		keysByProvider: map[string][]schemas.Key{},
	}

	modelsByProvider := map[string]map[string]struct{}{}
	for _, deployment := range catalog.Deployments {
		provider := strings.TrimSpace(deployment.Provider)
		envVar := strings.TrimSpace(catalog.Keys[provider])
		if envVar == "" {
			continue
		}
		if strings.TrimSpace(os.Getenv(envVar)) == "" {
			continue
		}
		if modelsByProvider[provider] == nil {
			modelsByProvider[provider] = map[string]struct{}{}
		}
		modelsByProvider[provider][deployment.Model] = struct{}{}
	}

	for provider, models := range modelsByProvider {
		envVar := catalog.Keys[provider]
		allowed := make([]string, 0, len(models))
		for model := range models {
			allowed = append(allowed, model)
		}
		sort.Strings(allowed)

		a.keysByProvider[provider] = []schemas.Key{{
			ID:     "mw-" + provider,
			Name:   "MW " + provider,
			Value:  *schemas.NewSecretVar("env." + envVar),
			Models: schemas.WhiteList(allowed),
			Weight: 1.0,
		}}
		a.providers = append(a.providers, schemas.ModelProvider(provider))
	}

	sort.Slice(a.providers, func(i, j int) bool { return a.providers[i] < a.providers[j] })
	return a
}

// GetConfiguredProviders implements schemas.Account.
func (a *account) GetConfiguredProviders() ([]schemas.ModelProvider, error) {
	return a.providers, nil
}

// GetKeysForProvider implements schemas.Account.
func (a *account) GetKeysForProvider(_ context.Context, provider schemas.ModelProvider) ([]schemas.Key, error) {
	keys, ok := a.keysByProvider[string(provider)]
	if !ok {
		return nil, fmt.Errorf("provider %q is not configured", provider)
	}
	return keys, nil
}

// GetConfigForProvider implements schemas.Account.
func (a *account) GetConfigForProvider(provider schemas.ModelProvider) (*schemas.ProviderConfig, error) {
	if _, ok := a.keysByProvider[string(provider)]; !ok {
		return nil, fmt.Errorf("provider %q is not configured", provider)
	}

	config := &schemas.ProviderConfig{
		NetworkConfig:            schemas.DefaultNetworkConfig,
		ConcurrencyAndBufferSize: schemas.DefaultConcurrencyAndBufferSize,
	}
	if baseURL := strings.TrimSpace(a.catalog.BaseURLs[string(provider)]); baseURL != "" {
		config.NetworkConfig.BaseURL = baseURL
		// Self-hosted and OpenAI-compatible gateways usually live on a private
		// network. Bifrost blocks RFC1918 by default, so opting in is required
		// for vLLM/Ollama on the LAN; it never allows link-local.
		config.NetworkConfig.AllowPrivateNetwork = true
	}
	return config, nil
}

// ActiveProviders lists the providers with credentials, for status reporting.
func (a *account) ActiveProviders() []string {
	if a == nil {
		return nil
	}
	out := make([]string, 0, len(a.providers))
	for _, provider := range a.providers {
		out = append(out, string(provider))
	}
	return out
}

// Gateway is a Bifrost instance bound to one catalog.
type Gateway struct {
	client  *bifrost.Bifrost
	account *account
	catalog *Catalog
	usage   *usageStore
}

// NewGateway initializes Bifrost from a catalog.
func NewGateway(ctx context.Context, catalog *Catalog) (*Gateway, error) {
	if err := catalog.Validate(); err != nil {
		return nil, err
	}
	acc := newAccount(catalog)
	if len(acc.providers) == 0 {
		return nil, fmt.Errorf("no AI provider has credentials configured")
	}

	store := newUsageStore()
	client, err := bifrost.Init(ctx, schemas.BifrostConfig{
		Account:    acc,
		Logger:     bifrost.NewNoOpLogger(),
		LLMPlugins: []schemas.LLMPlugin{&usagePlugin{store: store}},
	})
	if err != nil {
		return nil, fmt.Errorf("cannot initialize AI runtime: %w", err)
	}

	return &Gateway{client: client, account: acc, catalog: catalog, usage: store}, nil
}

// Catalog returns the catalog the gateway was built from.
func (g *Gateway) Catalog() *Catalog { return g.catalog }

// ActiveProviders lists the providers that have credentials.
func (g *Gateway) ActiveProviders() []string { return g.account.ActiveProviders() }

// Usage returns in-process request, token and cost totals for the window.
func (g *Gateway) Usage(hours int) usageSummary { return g.usage.summary(hours) }

// Shutdown releases Bifrost resources.
func (g *Gateway) Shutdown() {
	if g == nil || g.client == nil {
		return
	}
	g.client.Shutdown()
}
