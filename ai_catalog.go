package legacy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"moonwitness-control-plane/airuntime"
)

// The AI catalog is the MW AI runtime configuration. MW CP reads it to know
// which public aliases exist, which provider/model backs each one, and which
// deployments are explicitly free-eligible.
//
// The same file is read by the runtime (mw-cp ai-runtime), which executes
// through Bifrost. CP is the only authorized entry point and enforces the MW
// Free policy here, before a request is forwarded: an alias that is free-only
// can never resolve to a non-free deployment, even if the file says otherwise.
// An unsafe catalog disables the free alias rather than serving paid traffic.

const (
	aiFreeAlias = "mw-free"

	aiStrategyAuto    = "auto"
	aiStrategyFree    = "free"
	aiStrategyFast    = "fast"
	aiStrategyGeneral = "general"
	aiStrategyCode    = "code"
	aiStrategyReason  = "reason"
)

var aiRequiredAliases = []string{
	"mw-auto", aiFreeAlias, "mw-fast", "mw-general", "mw-code", "mw-reason",
}

// aiAliasStrategies maps the public alias to its selection strategy.
var aiAliasStrategies = map[string]string{
	"mw-auto":    aiStrategyAuto,
	aiFreeAlias:  aiStrategyFree,
	"mw-fast":    aiStrategyFast,
	"mw-general": aiStrategyGeneral,
	"mw-code":    aiStrategyCode,
	"mw-reason":  aiStrategyReason,
}

// aiDeployment is one provider/model pair from the catalog.
type aiDeployment struct {
	Alias        string   `json:"alias"`
	Model        string   `json:"model"`
	Provider     string   `json:"provider"`
	FreeEligible bool     `json:"free_eligible"`
	Tags         []string `json:"tags,omitempty"`
	// APIKeyEnv is the environment variable holding this provider's key,
	// resolved from the catalog's keys map.
	APIKeyEnv string `json:"-"`
}

// CredentialConfigured reports whether the provider key is set. The value
// itself is never read into a response.
func (d aiDeployment) CredentialConfigured() bool {
	if d.APIKeyEnv == "" {
		return false
	}
	return strings.TrimSpace(os.Getenv(d.APIKeyEnv)) != ""
}

// aiCatalog is the validated, in-memory view of the catalog.
type aiCatalog struct {
	Deployments []aiDeployment
	Fallbacks   map[string][]string
	Keys        map[string]string
	BaseURLs    map[string]string
	Warnings    []string
	SourcePath  string
}

// aiCatalogDocument mirrors the runtime's on-disk format.
type aiCatalogDocument struct {
	Deployments []struct {
		Alias        string   `json:"alias"`
		Provider     string   `json:"provider"`
		Model        string   `json:"model"`
		FreeEligible bool     `json:"free_eligible"`
		Tags         []string `json:"tags"`
	} `json:"deployments"`
	Fallbacks map[string][]string `json:"fallbacks"`
	Keys      map[string]string   `json:"keys"`
	BaseURLs  map[string]string   `json:"base_urls"`
}

// aiCatalogError marks a configuration problem that must not be ignored.
type aiCatalogError struct{ msg string }

func (e *aiCatalogError) Error() string { return e.msg }

// aiUnsafeFreeError means the free alias could reach a paid model.
type aiUnsafeFreeError struct{ msg string }

func (e *aiUnsafeFreeError) Error() string { return e.msg }

// loadAICatalog reads and validates the catalog file.
func loadAICatalog(path string) (*aiCatalog, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, &aiCatalogError{msg: "AI catalog path is not configured"}
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, &aiCatalogError{msg: fmt.Sprintf("cannot read AI catalog: %v", err)}
	}
	return parseAICatalog(raw, path)
}

func parseAICatalog(raw []byte, path string) (*aiCatalog, error) {
	var doc aiCatalogDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, &aiCatalogError{msg: fmt.Sprintf("AI catalog is not valid JSON: %v", err)}
	}
	if len(doc.Deployments) == 0 {
		return nil, &aiCatalogError{msg: "AI catalog has no deployments"}
	}

	catalog := &aiCatalog{
		Fallbacks:  map[string][]string{},
		Keys:       doc.Keys,
		BaseURLs:   doc.BaseURLs,
		SourcePath: path,
	}
	for i, entry := range doc.Deployments {
		alias := strings.TrimSpace(entry.Alias)
		provider := strings.TrimSpace(entry.Provider)
		model := strings.TrimSpace(entry.Model)
		if alias == "" {
			return nil, &aiCatalogError{msg: fmt.Sprintf("deployments[%d] has no alias", i)}
		}
		if provider == "" {
			return nil, &aiCatalogError{msg: fmt.Sprintf("deployments[%d] (%s) has no provider", i, alias)}
		}
		// CP and the runtime must reject the same catalog. Without this,
		// CP would report a healthy AI plane that the runtime refuses to start.
		if !airuntime.IsKnownProvider(provider) {
			return nil, &aiCatalogError{msg: fmt.Sprintf("deployments[%d] (%s): Bifrost has no provider %q", i, alias, provider)}
		}
		if model == "" {
			return nil, &aiCatalogError{msg: fmt.Sprintf("deployments[%d] (%s) has no model", i, alias)}
		}
		tags := make([]string, 0, len(entry.Tags))
		for _, tag := range entry.Tags {
			tags = append(tags, strings.TrimSpace(tag))
		}
		catalog.Deployments = append(catalog.Deployments, aiDeployment{
			Alias:        alias,
			Model:        model,
			Provider:     provider,
			FreeEligible: entry.FreeEligible,
			Tags:         tags,
			APIKeyEnv:    strings.TrimSpace(doc.Keys[provider]),
		})
	}
	for alias, targets := range doc.Fallbacks {
		catalog.Fallbacks[strings.TrimSpace(alias)] = append([]string{}, targets...)
	}
	keyProviders := make([]string, 0, len(doc.Keys))
	for provider := range doc.Keys {
		keyProviders = append(keyProviders, provider)
	}
	sort.Strings(keyProviders)
	for _, provider := range keyProviders {
		if !airuntime.IsKnownProvider(provider) {
			return nil, &aiCatalogError{msg: fmt.Sprintf("keys: Bifrost has no provider %q", provider)}
		}
	}

	if err := catalog.validate(); err != nil {
		return nil, err
	}
	return catalog, nil
}

// validate enforces the alias contract and the MW Free guarantee.
func (c *aiCatalog) validate() error {
	for _, required := range aiRequiredAliases {
		if len(c.deploymentsFor(required)) == 0 {
			return &aiCatalogError{msg: fmt.Sprintf("required alias %q has no deployments", required)}
		}
	}
	if unsafe := c.unsafeFreeDeployments(); len(unsafe) > 0 {
		return &aiUnsafeFreeError{msg: fmt.Sprintf(
			"alias %q contains non-free deployments: %s", aiFreeAlias, strings.Join(unsafe, ", "))}
	}
	if unsafe := c.unsafeFreeFallbacks(); len(unsafe) > 0 {
		return &aiUnsafeFreeError{msg: fmt.Sprintf(
			"alias %q can fall back to non-free deployments: %s", aiFreeAlias, strings.Join(unsafe, ", "))}
	}

	c.Warnings = c.Warnings[:0]
	for _, deployment := range c.Deployments {
		if deployment.APIKeyEnv == "" {
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"%s/%s: no credential is mapped for provider %q",
				deployment.Alias, deployment.Model, deployment.Provider))
			continue
		}
		if !deployment.CredentialConfigured() {
			c.Warnings = append(c.Warnings, fmt.Sprintf(
				"%s/%s: %s is not set", deployment.Alias, deployment.Model, deployment.APIKeyEnv))
		}
	}
	sort.Strings(c.Warnings)
	return nil
}

func (c *aiCatalog) deploymentsFor(alias string) []aiDeployment {
	out := make([]aiDeployment, 0, 2)
	for _, deployment := range c.Deployments {
		if deployment.Alias == alias {
			out = append(out, deployment)
		}
	}
	return out
}

func (c *aiCatalog) unsafeFreeDeployments() []string {
	var unsafe []string
	for _, deployment := range c.deploymentsFor(aiFreeAlias) {
		if !deployment.FreeEligible {
			unsafe = append(unsafe, deployment.Model)
		}
	}
	return unsafe
}

// unsafeFreeFallbacks walks the fallback graph from mw-free and reports any
// non-free deployment reachable from it. Cycles are handled by the visited set.
func (c *aiCatalog) unsafeFreeFallbacks() []string {
	visited := map[string]bool{}
	queue := []string{aiFreeAlias}
	var unsafe []string
	for len(queue) > 0 {
		alias := queue[0]
		queue = queue[1:]
		if visited[alias] {
			continue
		}
		visited[alias] = true
		if alias != aiFreeAlias {
			for _, deployment := range c.deploymentsFor(alias) {
				if !deployment.FreeEligible {
					unsafe = append(unsafe, alias+"->"+deployment.Model)
				}
			}
		}
		queue = append(queue, c.Fallbacks[alias]...)
	}
	sort.Strings(unsafe)
	return unsafe
}

// aliases returns the public aliases in catalog order.
func (c *aiCatalog) aliases() []string {
	seen := map[string]bool{}
	var out []string
	for _, deployment := range c.Deployments {
		if !seen[deployment.Alias] {
			seen[deployment.Alias] = true
			out = append(out, deployment.Alias)
		}
	}
	return out
}

func (c *aiCatalog) providers() []string {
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

// aiResolution is the outcome of resolving a requested model name.
type aiResolution struct {
	Alias       string
	Strategy    string
	FreeOnly    bool
	Deployments []aiDeployment
}

var errAIUnknownModel = errors.New("unknown model or alias")

// resolve maps a requested name to catalog deployments. A public alias is
// validated against the free policy; a direct model name must exist in the
// catalog, so a typo cannot silently reach an unintended provider.
func (c *aiCatalog) resolve(name string) (aiResolution, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return aiResolution{}, errAIUnknownModel
	}

	if deployments := c.deploymentsFor(name); len(deployments) > 0 {
		freeOnly := name == aiFreeAlias || aiAliasStrategies[name] == aiStrategyFree
		if freeOnly {
			for _, deployment := range deployments {
				if !deployment.FreeEligible {
					return aiResolution{}, &aiUnsafeFreeError{msg: fmt.Sprintf(
						"alias %q is free-only but deployment %q is not free-eligible", name, deployment.Model)}
				}
			}
		}
		return aiResolution{
			Alias:       name,
			Strategy:    aiAliasStrategies[name],
			FreeOnly:    freeOnly,
			Deployments: deployments,
		}, nil
	}

	for _, deployment := range c.Deployments {
		if deployment.Model == name {
			return aiResolution{Strategy: "direct", Deployments: []aiDeployment{deployment}}, nil
		}
	}
	return aiResolution{}, errAIUnknownModel
}

// freeCapacityAvailable reports whether at least one free-eligible deployment
// has its credential configured. Used to fail fast with a clear message
// instead of forwarding a request that cannot succeed.
func (c *aiCatalog) freeCapacityAvailable() bool {
	for _, deployment := range c.deploymentsFor(aiFreeAlias) {
		if deployment.FreeEligible && deployment.CredentialConfigured() {
			return true
		}
	}
	return false
}
