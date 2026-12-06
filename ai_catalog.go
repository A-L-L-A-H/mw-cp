package legacy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// The AI catalog is the LiteLLM configuration file: MW CP reads it to know
// which public aliases exist, which upstream models back them, and which are
// explicitly free-eligible. LiteLLM remains the only execution engine.
//
// MW CP enforces the MW Free policy here, before a request is forwarded:
// an alias that is free-only can never resolve to a non-free deployment, even
// if the config file says otherwise. An unsafe config disables the free alias
// rather than silently serving paid traffic.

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

// aiDeployment is one provider/model pair from the LiteLLM config.
type aiDeployment struct {
	Alias        string   `json:"alias"`
	Model        string   `json:"model"`
	Provider     string   `json:"provider"`
	APIKeyEnv    string   `json:"-"`
	FreeEligible bool     `json:"free_eligible"`
	Tags         []string `json:"tags,omitempty"`
}

// CredentialConfigured reports whether the referenced environment variable is
// set. The value itself is never read into a response.
func (d aiDeployment) CredentialConfigured() bool {
	if d.APIKeyEnv == "" {
		return false
	}
	return strings.TrimSpace(os.Getenv(d.APIKeyEnv)) != ""
}

// aiCatalog is the validated, in-memory view of the LiteLLM config.
type aiCatalog struct {
	Deployments []aiDeployment
	Fallbacks   map[string][]string
	Warnings    []string
	SourcePath  string
}

type aiConfigDocument struct {
	ModelList []struct {
		ModelName     string `yaml:"model_name"`
		LiteLLMParams struct {
			Model  string `yaml:"model"`
			APIKey string `yaml:"api_key"`
		} `yaml:"litellm_params"`
		ModelInfo struct {
			FreeEligible bool     `yaml:"mw_free_eligible"`
			Tags         []string `yaml:"tags"`
		} `yaml:"model_info"`
	} `yaml:"model_list"`
	RouterSettings struct {
		Fallbacks []map[string][]string `yaml:"fallbacks"`
	} `yaml:"router_settings"`
}

// aiCatalogError marks a configuration problem that must not be ignored.
type aiCatalogError struct{ msg string }

func (e *aiCatalogError) Error() string { return e.msg }

// aiUnsafeFreeError means the free alias could reach a paid model.
type aiUnsafeFreeError struct{ msg string }

func (e *aiUnsafeFreeError) Error() string { return e.msg }

func aiProviderOf(model string) string {
	if idx := strings.IndexByte(model, '/'); idx > 0 {
		return model[:idx]
	}
	return "unknown"
}

func aiAPIKeyEnv(raw string) string {
	raw = strings.TrimSpace(raw)
	const prefix = "os.environ/"
	if strings.HasPrefix(raw, prefix) {
		return strings.TrimSpace(strings.TrimPrefix(raw, prefix))
	}
	return ""
}

// loadAICatalog reads and validates the LiteLLM config file.
func loadAICatalog(path string) (*aiCatalog, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, &aiCatalogError{msg: "AI config path is not configured"}
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, &aiCatalogError{msg: fmt.Sprintf("cannot read AI config: %v", err)}
	}
	return parseAICatalog(raw, path)
}

func parseAICatalog(raw []byte, path string) (*aiCatalog, error) {
	var doc aiConfigDocument
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, &aiCatalogError{msg: fmt.Sprintf("AI config is not valid YAML: %v", err)}
	}
	if len(doc.ModelList) == 0 {
		return nil, &aiCatalogError{msg: "AI config has no model_list entries"}
	}

	catalog := &aiCatalog{Fallbacks: map[string][]string{}, SourcePath: path}
	for i, entry := range doc.ModelList {
		alias := strings.TrimSpace(entry.ModelName)
		model := strings.TrimSpace(entry.LiteLLMParams.Model)
		if alias == "" {
			return nil, &aiCatalogError{msg: fmt.Sprintf("model_list[%d] has no model_name", i)}
		}
		if model == "" {
			return nil, &aiCatalogError{msg: fmt.Sprintf("model_list[%d] (%s) has no litellm_params.model", i, alias)}
		}
		tags := make([]string, 0, len(entry.ModelInfo.Tags))
		for _, tag := range entry.ModelInfo.Tags {
			tags = append(tags, strings.TrimSpace(tag))
		}
		catalog.Deployments = append(catalog.Deployments, aiDeployment{
			Alias:        alias,
			Model:        model,
			Provider:     aiProviderOf(model),
			APIKeyEnv:    aiAPIKeyEnv(entry.LiteLLMParams.APIKey),
			FreeEligible: entry.ModelInfo.FreeEligible,
			Tags:         tags,
		})
	}
	for _, mapping := range doc.RouterSettings.Fallbacks {
		for alias, targets := range mapping {
			catalog.Fallbacks[alias] = append(catalog.Fallbacks[alias], targets...)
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
		if deployment.APIKeyEnv != "" && !deployment.CredentialConfigured() {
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

// aliases returns the public aliases in config order.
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
