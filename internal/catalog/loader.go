// Package catalog loads one-file YAML manifests describing deployable apps.
package catalog

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Manifest is the MW catalog schema consumed by the control plane.
type Manifest struct {
	AppID       string      `json:"app_id"`
	DisplayName string      `json:"display_name"`
	Description string      `json:"description"`
	Icon        string      `json:"icon"`
	Category    string      `json:"category"`
	EnvSchema   []EnvField  `json:"env_schema"`
	Ports       []int       `json:"ports"`
	Volumes     []string    `json:"volumes"`
	Healthcheck Healthcheck `json:"healthcheck"`
}

// EnvField describes one configurable environment variable.
type EnvField struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Default     string `json:"default"`
	Required    bool   `json:"required"`
	Secret      bool   `json:"secret"`
}

// Healthcheck describes the liveness probe for the primary container.
type Healthcheck struct {
	Service string `json:"service"`
	Command string `json:"command"`
	Path    string `json:"path"`
	Port    int    `json:"port"`
}

// Categories is the canonical category list admitted by the loader.
var Categories = []string{
	"databases", "caches", "queues", "search", "analytics",
	"monitoring", "auth", "cms", "ecommerce", "devtools", "ai",
}

// DefaultDir is the conventional location of catalog manifests.
const DefaultDir = "catalog/manifests"

// Load reads one YAML manifest from path.
func Load(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("catalog: read %s: %w", path, err)
	}
	manifest, err := Parse(string(data))
	if err != nil {
		return nil, fmt.Errorf("catalog: parse %s: %w", path, err)
	}
	return manifest, nil
}

// LoadDir reads every .yaml manifest under dir and validates each one.
func LoadDir(dir string) ([]Manifest, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("catalog: read dir %s: %w", dir, err)
	}
	manifests := make([]Manifest, 0, len(entries))
	seen := map[string]string{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		manifest, err := Load(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		if previous, exists := seen[manifest.AppID]; exists {
			return nil, fmt.Errorf("catalog: duplicate app_id %q in %s and %s", manifest.AppID, previous, entry.Name())
		}
		seen[manifest.AppID] = entry.Name()
		manifests = append(manifests, *manifest)
	}
	sort.Slice(manifests, func(i, j int) bool { return manifests[i].AppID < manifests[j].AppID })
	return manifests, nil
}

// Parse decodes a minimal YAML subset: scalars, lists of scalars, and lists
// of one-level maps. It intentionally has no external dependencies.
func Parse(source string) (*Manifest, error) {
	lines, err := splitLines(source)
	if err != nil {
		return nil, err
	}
	manifest := &Manifest{}
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if line.indent != 0 || strings.HasPrefix(line.text, "- ") || line.text == "-" {
			return nil, fmt.Errorf("unexpected line %d: %q", i+1, line.text)
		}
		key, raw, ok := splitKV(line.text)
		if !ok {
			return nil, fmt.Errorf("expected key at line %d: %q", i+1, line.text)
		}
		switch key {
		case "app_id":
			manifest.AppID, err = scalar(raw)
		case "display_name":
			manifest.DisplayName, err = scalar(raw)
		case "description":
			manifest.Description, err = scalar(raw)
		case "icon":
			manifest.Icon, err = scalar(raw)
		case "category":
			manifest.Category, err = scalar(raw)
		case "env_schema":
			if raw == "[]" {
				manifest.EnvSchema = nil
			} else {
				manifest.EnvSchema, i, err = parseEnv(lines, i)
			}
		case "ports":
			if raw == "[]" {
				manifest.Ports = nil
			} else {
				manifest.Ports, i, err = parseIntList(lines, i)
			}
		case "volumes":
			if raw == "[]" {
				manifest.Volumes = nil
			} else {
				manifest.Volumes, i, err = parseStringList(lines, i)
			}
		case "healthcheck":
			if raw == "{}" {
				manifest.Healthcheck = Healthcheck{}
			} else {
				manifest.Healthcheck, i, err = parseHealth(lines, i)
			}
		default:
			return nil, fmt.Errorf("unknown field %q at line %d", key, i+1)
		}
		if err != nil {
			return nil, fmt.Errorf("%s at line %d: %w", key, i+1, err)
		}
	}
	if err := validate(manifest); err != nil {
		return nil, err
	}
	return manifest, nil
}

type sourceLine struct {
	indent int
	text   string
}

func splitLines(source string) ([]sourceLine, error) {
	var lines []sourceLine
	for number, raw := range strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(raw) == "" || strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		if strings.Contains(raw, "\t") {
			return nil, fmt.Errorf("tab indentation at line %d", number+1)
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if indent%2 != 0 {
			return nil, fmt.Errorf("indent must be a multiple of two at line %d", number+1)
		}
		lines = append(lines, sourceLine{indent: indent, text: strings.TrimSpace(raw)})
	}
	return lines, nil
}

func splitKV(text string) (string, string, bool) {
	index := strings.Index(text, ":")
	if index <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(text[:index]), strings.TrimSpace(text[index+1:]), true
}

func scalar(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("empty scalar")
	}
	if raw == "[]" || raw == "{}" {
		return "", nil
	}
	if strings.HasPrefix(raw, "\"") {
		if !strings.HasSuffix(raw, "\"") || len(raw) < 2 {
			return "", fmt.Errorf("unterminated quoted scalar")
		}
		return unquote(raw[1 : len(raw)-1])
	}
	if strings.HasPrefix(raw, "'") {
		if !strings.HasSuffix(raw, "'") || len(raw) < 2 {
			return "", fmt.Errorf("unterminated quoted scalar")
		}
		return strings.ReplaceAll(raw[1:len(raw)-1], "''", "'"), nil
	}
	return raw, nil
}

func unquote(value string) (string, error) {
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' {
			out.WriteByte(value[i])
			continue
		}
		if i+1 >= len(value) {
			return "", fmt.Errorf("trailing escape")
		}
		i++
		switch value[i] {
		case 'n':
			out.WriteByte('\n')
		case 'r':
			out.WriteByte('\r')
		case 't':
			out.WriteByte('\t')
		case '"', '\\':
			out.WriteByte(value[i])
		default:
			return "", fmt.Errorf("unsupported escape \\%c", value[i])
		}
	}
	return out.String(), nil
}

func parseEnv(lines []sourceLine, start int) ([]EnvField, int, error) {
	first := start + 1
	if first >= len(lines) || lines[first].indent < 2 {
		return nil, start, fmt.Errorf("expected env_schema entries")
	}
	if lines[first].indent == 2 && strings.TrimSpace(lines[first].text) == "[]" {
		return nil, first, nil
	}
	var entries []EnvField
	i := start + 1
	for i < len(lines) && lines[i].indent >= 2 {
		line := lines[i]
		if line.indent != 2 || !strings.HasPrefix(line.text, "- ") {
			return nil, i, fmt.Errorf("expected env_schema item at line %d", i+1)
		}
		field, raw, ok := splitKV(strings.TrimPrefix(line.text, "- "))
		if !ok || field != "key" {
			return nil, i, fmt.Errorf("expected env_schema key at line %d", i+1)
		}
		keyValue, err := scalar(raw)
		if err != nil {
			return nil, i, err
		}
		entry := EnvField{Key: keyValue}
		i++
		for i < len(lines) && lines[i].indent == 4 {
			subkey, subraw, ok := splitKV(lines[i].text)
			if !ok {
				return nil, i, fmt.Errorf("expected env_schema field at line %d", i+1)
			}
			switch subkey {
			case "label":
				entry.Label, err = scalar(subraw)
			case "description":
				entry.Description, err = scalar(subraw)
			case "default":
				entry.Default, err = scalar(subraw)
			case "required":
				entry.Required, err = boolValue(subraw)
			case "secret":
				entry.Secret, err = boolValue(subraw)
			default:
				return nil, i, fmt.Errorf("unknown env_schema field %q", subkey)
			}
			if err != nil {
				return nil, i, err
			}
			i++
		}
		entries = append(entries, entry)
	}
	return entries, i - 1, nil
}

func parseIntList(lines []sourceLine, start int) ([]int, int, error) {
	values, next, err := parseStringList(lines, start)
	if err != nil {
		return nil, next, err
	}
	ports := make([]int, 0, len(values))
	for _, value := range values {
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return nil, next, fmt.Errorf("invalid port %q", value)
		}
		ports = append(ports, port)
	}
	return ports, next, nil
}

func parseStringList(lines []sourceLine, start int) ([]string, int, error) {
	first := start + 1
	if first >= len(lines) || lines[first].indent < 2 {
		return nil, start, fmt.Errorf("expected list entries")
	}
	if lines[first].indent == 2 && strings.TrimSpace(lines[first].text) == "[]" {
		return nil, first, nil
	}
	var values []string
	i := start + 1
	for i < len(lines) && lines[i].indent >= 2 {
		if lines[i].indent != 2 || !strings.HasPrefix(lines[i].text, "- ") {
			return nil, i, fmt.Errorf("expected list item at line %d", i+1)
		}
		value, err := scalar(strings.TrimPrefix(lines[i].text, "- "))
		if err != nil {
			return nil, i, err
		}
		values = append(values, value)
		i++
	}
	return values, i - 1, nil
}

func parseHealth(lines []sourceLine, start int) (Healthcheck, int, error) {
	check := Healthcheck{}
	i := start + 1
	for i < len(lines) && lines[i].indent >= 2 {
		if lines[i].indent != 2 {
			return check, i, fmt.Errorf("unexpected healthcheck indentation at line %d", i+1)
		}
		key, raw, ok := splitKV(lines[i].text)
		if !ok {
			return check, i, fmt.Errorf("expected healthcheck field at line %d", i+1)
		}
		var err error
		switch key {
		case "service":
			check.Service, err = scalar(raw)
		case "command":
			check.Command, err = scalar(raw)
		case "path":
			check.Path, err = scalar(raw)
		case "port":
			port, convErr := strconv.Atoi(raw)
			if convErr != nil || port < 0 || port > 65535 {
				err = fmt.Errorf("invalid healthcheck port %q", raw)
			} else {
				check.Port = port
			}
		default:
			return check, i, fmt.Errorf("unknown healthcheck field %q", key)
		}
		if err != nil {
			return check, i, err
		}
		i++
	}
	return check, i - 1, nil
}

func boolValue(raw string) (bool, error) {
	switch raw {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("invalid boolean %q", raw)
}

func validate(manifest *Manifest) error {
	if manifest.AppID == "" {
		return fmt.Errorf("app_id is required")
	}
	if strings.ToLower(manifest.AppID) != manifest.AppID {
		return fmt.Errorf("app_id must be lowercase")
	}
	if manifest.DisplayName == "" {
		return fmt.Errorf("display_name is required")
	}
	if manifest.Description == "" {
		return fmt.Errorf("description is required")
	}
	if manifest.Icon == "" {
		return fmt.Errorf("icon is required")
	}
	validCategory := false
	for _, category := range Categories {
		if manifest.Category == category {
			validCategory = true
			break
		}
	}
	if !validCategory {
		return fmt.Errorf("category %q is not recognised", manifest.Category)
	}
	seen := map[string]bool{}
	for _, field := range manifest.EnvSchema {
		if field.Key == "" {
			return fmt.Errorf("env_schema key is required")
		}
		if seen[field.Key] {
			return fmt.Errorf("duplicate env_schema key %q", field.Key)
		}
		seen[field.Key] = true
	}
	if len(manifest.Ports) == 0 {
		return fmt.Errorf("at least one port is required")
	}
	if manifest.Healthcheck.Service == "" {
		return fmt.Errorf("healthcheck.service is required")
	}
	return nil
}
