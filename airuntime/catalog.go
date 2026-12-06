package airuntime

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// The MW AI runtime is a thin execution layer over Bifrost (Apache-2.0, Go).
// MW CP owns policy: which public aliases exist, which deployments are
// free-eligible, and which provider credentials are configured. The runtime
// only translates that policy into a Bifrost provider/key set and executes.
//
// The runtime never makes an authorization or pricing decision on its own: it
// is bound to loopback, requires the shared bearer token, and refuses to start
// if the catalog would let the free alias reach a paid model.

const (
	// DefaultListen is loopback-only on purpose. The runtime must never be
	// reachable from the network: CP is the only authorized entry point.
	DefaultListen = "127.0.0.1:4401"

	// FreeAlias is the MW Free public alias. It may only ever resolve to
	// free-eligible deployments.
	FreeAlias = "mw-free"

	// CatalogFileEnv names the catalog path environment variable.
	CatalogFileEnv = "MW_AI_CATALOG"

	// TokenEnv names the shared bearer token environment variable.
	TokenEnv = "MW_AI_RUNTIME_TOKEN"
)

// ErrUnsafeFree marks a catalog that would let the free alias reach a paid model.
var ErrUnsafeFree = errors.New("mw-free could reach a non-free model")

// Deployment is one provider/model pair that can serve an alias.
type Deployment struct {
	// Alias is the public name clients request (mw-auto, mw-free, ...).
	Alias string `json:"alias"`
	// Provider is the Bifrost provider key (openai, anthropic, gemini, ...).
	Provider string `json:"provider"`
	// Model is the model identifier sent on the wire to the provider.
	Model string `json:"model"`
	// FreeEligible marks a deployment that may serve mw-free traffic.
	FreeEligible bool `json:"free_eligible"`
}

// Catalog is the runtime's validated view of the AI configuration.
type Catalog struct {
	Deployments []Deployment `json:"deployments"`
	// Fallbacks maps an alias to the aliases tried, in order, after a failure.
	Fallbacks map[string][]string `json:"fallbacks,omitempty"`
	// Keys maps a provider to the environment variable holding its API key.
	// A provider with no entry is not configured and is skipped at startup.
	Keys map[string]string `json:"keys,omitempty"`
	// BaseURLs overrides a provider endpoint, for OpenAI-compatible gateways
	// (OpenRouter, DeepSeek, Groq, vLLM, Ollama, ...).
	BaseURLs map[string]string `json:"base_urls,omitempty"`
}

// RequiredAliases are the public aliases MW promises. A catalog missing one is
// rejected at load time rather than failing later on a live request.
var RequiredAliases = []string{
	"mw-auto", FreeAlias, "mw-fast", "mw-general", "mw-code", "mw-reason",
}

// LoadCatalog reads and validates a catalog file.
func LoadCatalog(path string) (*Catalog, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("AI catalog path is not configured")
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("cannot read AI catalog: %w", err)
	}
	return ParseCatalog(raw)
}

// ParseCatalog validates a catalog document.
func ParseCatalog(raw []byte) (*Catalog, error) {
	var catalog Catalog
	if err := json.Unmarshal(raw, &catalog); err != nil {
		return nil, fmt.Errorf("AI catalog is not valid JSON: %w", err)
	}
	if err := catalog.Validate(); err != nil {
		return nil, err
	}
	return &catalog, nil
}

// Validate enforces the alias contract and the MW Free guarantee.
func (c *Catalog) Validate() error {
	if len(c.Deployments) == 0 {
		return fmt.Errorf("AI catalog has no deployments")
	}
	for i, deployment := range c.Deployments {
		if strings.TrimSpace(deployment.Alias) == "" {
			return fmt.Errorf("deployments[%d] has no alias", i)
		}
		if strings.TrimSpace(deployment.Provider) == "" {
			return fmt.Errorf("deployments[%d] (%s) has no provider", i, deployment.Alias)
		}
		if strings.TrimSpace(deployment.Model) == "" {
			return fmt.Errorf("deployments[%d] (%s) has no model", i, deployment.Alias)
		}
	}
	// A provider name the engine has no adapter for is a configuration error,
	// not a runtime surprise. Validate here so both CP and the runtime reject
	// the same catalog before any request is served.
	for i, deployment := range c.Deployments {
		if !IsKnownProvider(deployment.Provider) {
			return fmt.Errorf("deployments[%d] (%s): Bifrost has no provider %q", i, deployment.Alias, deployment.Provider)
		}
	}
	keyProviders := make([]string, 0, len(c.Keys))
	for provider := range c.Keys {
		keyProviders = append(keyProviders, provider)
	}
	sort.Strings(keyProviders)
	for _, provider := range keyProviders {
		if !IsKnownProvider(provider) {
			return fmt.Errorf("keys: Bifrost has no provider %q", provider)
		}
	}

	for _, required := range RequiredAliases {
		if len(c.DeploymentsFor(required)) == 0 {
			return fmt.Errorf("required alias %q has no deployments", required)
		}
	}
	if unsafe := c.unsafeFree(); len(unsafe) > 0 {
		return fmt.Errorf("%w: %s", ErrUnsafeFree, strings.Join(unsafe, ", "))
	}
	return nil
}

// knownProviders is the set of adapters Bifrost actually ships. Custom
// providers are a separate Bifrost feature that needs extra configuration our
// catalog does not express, so they are deliberately not accepted here.
var knownProviders = func() map[string]struct{} {
	out := make(map[string]struct{}, len(schemas.StandardProviders))
	for _, provider := range schemas.StandardProviders {
		out[string(provider)] = struct{}{}
	}
	return out
}()

// IsKnownProvider reports whether Bifrost ships an adapter for name. Both CP
// and the runtime use it so they reject the same catalog, not just their own
// slice of it.
func IsKnownProvider(name string) bool {
	_, ok := knownProviders[name]
	return ok
}

// unsafeFree reports every non-free path reachable from the free alias: a
// direct deployment or one reached through the fallback graph.
func (c *Catalog) unsafeFree() []string {
	var unsafe []string
	for _, deployment := range c.DeploymentsFor(FreeAlias) {
		if !deployment.FreeEligible {
			unsafe = append(unsafe, deployment.Alias+"->"+deployment.Model)
		}
	}
	seen := map[string]bool{FreeAlias: true}
	queue := append([]string{}, c.Fallbacks[FreeAlias]...)
	for len(queue) > 0 {
		alias := queue[0]
		queue = queue[1:]
		if seen[alias] {
			continue
		}
		seen[alias] = true
		for _, deployment := range c.DeploymentsFor(alias) {
			if !deployment.FreeEligible {
				unsafe = append(unsafe, FreeAlias+"->"+alias+"->"+deployment.Model)
			}
		}
		queue = append(queue, c.Fallbacks[alias]...)
	}
	sort.Strings(unsafe)
	return unsafe
}

// DeploymentsFor returns the deployments serving an alias, in catalog order.
func (c *Catalog) DeploymentsFor(alias string) []Deployment {
	out := make([]Deployment, 0, 2)
	for _, deployment := range c.Deployments {
		if deployment.Alias == alias {
			out = append(out, deployment)
		}
	}
	return out
}

// Aliases returns the public aliases in catalog order, de-duplicated.
func (c *Catalog) Aliases() []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(RequiredAliases))
	for _, deployment := range c.Deployments {
		if !seen[deployment.Alias] {
			seen[deployment.Alias] = true
			out = append(out, deployment.Alias)
		}
	}
	return out
}

// Providers returns the distinct providers in the catalog, sorted.
func (c *Catalog) Providers() []string {
	seen := map[string]bool{}
	var out []string
	for _, deployment := range c.Deployments {
		if !seen[deployment.Provider] {
			seen[deployment.Provider] = true
			out = append(out, deployment.Provider)
		}
	}
	sort.Strings(out)
	return out
}

// Resolve maps a requested name to the deployments that may serve it.
//
// A public alias resolves to its deployments. A bare model name resolves to the
// deployments that carry it, so a direct model request still gets fallbacks. An
// unknown name is an error: the runtime never guesses a provider.
//
// Only deployments whose provider has a credential are returned. A provider
// without a key is not registered with Bifrost, so leaving it in the list would
// make it the primary and fail the request before any fallback is tried: the
// catalog's first choice is frequently the one the operator has not paid for.
// Filtering here turns "openrouter is down" into "use the next deployment"
// rather than a hard error.
func (c *Catalog) Resolve(name string) (alias string, deployments []Deployment, err error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil, fmt.Errorf("model is required")
	}
	if matched := c.DeploymentsFor(name); len(matched) > 0 {
		return name, c.configuredOnly(matched), nil
	}
	for _, deployment := range c.Deployments {
		if deployment.Model == name {
			deployments = append(deployments, deployment)
		}
	}
	if len(deployments) == 0 {
		return "", nil, fmt.Errorf("unknown model or alias %q", name)
	}
	return "", c.configuredOnly(deployments), nil
}

// configuredOnly keeps the deployments whose provider key is set, preserving
// catalog order so priority is still the author's decision.
func (c *Catalog) configuredOnly(deployments []Deployment) []Deployment {
	out := make([]Deployment, 0, len(deployments))
	for _, deployment := range deployments {
		if c.providerConfigured(deployment.Provider) {
			out = append(out, deployment)
		}
	}
	return out
}

// FreeCapacity reports whether at least one free-eligible deployment has its
// provider key configured. Used to fail fast instead of sending a request that
// cannot succeed.
func (c *Catalog) FreeCapacity() bool {
	for _, deployment := range c.DeploymentsFor(FreeAlias) {
		if deployment.FreeEligible && c.providerConfigured(deployment.Provider) {
			return true
		}
	}
	return false
}

func (c *Catalog) providerConfigured(provider string) bool {
	envVar, ok := c.Keys[provider]
	if !ok || strings.TrimSpace(envVar) == "" {
		return false
	}
	return strings.TrimSpace(os.Getenv(envVar)) != ""
}
