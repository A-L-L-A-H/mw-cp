package compose

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
)

const (
	dollarSentinel = "\x00$\x00"
	unsetVarFormat = "variable %s is not set, left as written"
)

var (
	magicVarPattern = regexp.MustCompile(`\$\{MW_([A-Za-z0-9_]+?)(?::-([^}]*))?\}|\$MW_([A-Za-z0-9_]+)`)
	generationKinds = map[string]bool{
		"PASSWORD":    true,
		"USER":        true,
		"BASE64":      true,
		"HEX":         true,
		"REALBASE64":  true,
		"BASE64BYTES": true,
	}
)

const (
	defaultPasswordLength = 32
	defaultUsernameLength = 16
	defaultHexLength      = 64
	defaultBase64Length   = 32
	defaultBase64Bytes    = 32
)

const (
	maxInterpolationDepth = 16
	maxInterpolatedLen    = 64 << 10
)

type MagicVar struct {
	Token       string
	Kind        string
	Key         string
	Length      int
	Default     string
	HasDefault  bool
	Generatable bool
}

func FindMagicVars(s string) []MagicVar {
	matches := magicVarPattern.FindAllStringSubmatch(s, -1)
	out := make([]MagicVar, 0, len(matches))
	for _, m := range matches {
		name := m[1]
		if name == "" {
			name = m[3]
		}
		kind, key, length := splitMagicVarName(name)
		out = append(out, MagicVar{
			Token:       m[0],
			Kind:        kind,
			Key:         key,
			Length:      length,
			Default:     m[2],
			HasDefault:  strings.Contains(m[0], ":-"),
			Generatable: generationKinds[kind],
		})
	}
	return out
}

func splitMagicVarName(name string) (kind, key string, length int) {
	switch name {
	case "APP_ID", "TENANT_ID", "DOMAIN", "INTERNAL_SECRET":
		return name, "", 0
	}
	kind, rest, found := strings.Cut(name, "_")
	if !found {
		return kind, "", 0
	}
	if generationKinds[kind] {
		if lenPart, keyPart, found := strings.Cut(rest, "_"); found {
			if n, err := parseInt(lenPart); err == nil {
				return kind, keyPart, n
			}
		} else if n, err := parseInt(rest); err == nil {
			return kind, "", n
		}
	}
	return kind, rest, 0
}

func parseInt(s string) (int, error) {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("not an integer")
		}
		n = n*10 + int(r-'0')
	}
	return n, nil
}

func GenerateValue(kind string, length int) (string, error) {
	length = orDefault(length, defaultLength(kind))
	switch kind {
	case "PASSWORD":
		return randomString(alphanumeric, length)
	case "USER":
		return randomString(lowerAlphanumeric, length)
	case "HEX":
		return randomHex(length)
	case "BASE64", "REALBASE64":
		return randomBase64(length)
	case "BASE64BYTES":
		return randomBase64Bytes(length)
	default:
		return "", fmt.Errorf("compose: %q is not a generatable magic-var kind", kind)
	}
}

func defaultLength(kind string) int {
	switch kind {
	case "PASSWORD":
		return defaultPasswordLength
	case "USER":
		return defaultUsernameLength
	case "HEX":
		return defaultHexLength
	case "BASE64", "REALBASE64":
		return defaultBase64Length
	case "BASE64BYTES":
		return defaultBase64Bytes
	default:
		return 32
	}
}

func orDefault(length, def int) int {
	if length <= 0 {
		return def
	}
	return length
}

const (
	alphanumeric      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	lowerAlphanumeric = "abcdefghijklmnopqrstuvwxyz0123456789"
)

func randomString(alphabet string, length int) (string, error) {
	buf := make([]byte, length)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("compose: generate random string: %w", err)
	}
	out := make([]byte, length)
	for i, b := range buf {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out), nil
}

func randomHex(length int) (string, error) {
	buf := make([]byte, (length+1)/2)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("compose: generate random hex: %w", err)
	}
	return fmt.Sprintf("%x", buf)[:length], nil
}

func randomBase64(length int) (string, error) {
	buf := make([]byte, length)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("compose: generate random base64: %w", err)
	}
	enc := base64.RawURLEncoding.EncodeToString(buf)
	if len(enc) < length {
		return enc, nil
	}
	return enc[:length], nil
}

func randomBase64Bytes(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("compose: generate random base64 bytes: %w", err)
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}

func unescapeDollar(s string) string {
	if !strings.Contains(s, dollarSentinel) {
		return s
	}
	return strings.ReplaceAll(s, dollarSentinel, "$")
}

func InterpolateValue(s string, vars map[string]string, warn func(string)) (string, error) {
	if len(s) > maxInterpolatedLen {
		return "", fmt.Errorf("value is longer than the %d byte interpolation limit", maxInterpolatedLen)
	}
	return interpolateDepth(s, vars, warn, 0, "")
}

func interpolateDepth(s string, vars map[string]string, warn func(string), depth int, parent string) (string, error) {
	if depth > maxInterpolationDepth {
		return "", fmt.Errorf("variable %s: ${...} nesting is deeper than the limit of %d", parent, maxInterpolationDepth)
	}
	if !strings.Contains(s, "$") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '$' || i+1 >= len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		if s[i+1] == '$' {
			b.WriteByte('$')
			i += 2
			continue
		}
		if s[i+1] != '{' {
			b.WriteByte(s[i])
			i++
			continue
		}
		end, ok := closingBrace(s, i+2)
		name, rest := splitVarName(s[i+2 : end])
		if !ok || name == "" {
			cut := strings.IndexByte(s[i:], '}')
			if cut < 0 {
				b.WriteString(s[i:])
				return b.String(), nil
			}
			b.WriteString(s[i : i+cut+1])
			i += cut + 1
			continue
		}
		out, err := expandVar(name, rest, vars, warn, depth)
		if err != nil {
			return "", err
		}
		b.WriteString(out)
		if b.Len() > maxInterpolatedLen {
			return "", fmt.Errorf("variable %s: expanded value is longer than the %d byte limit", name, maxInterpolatedLen)
		}
		i = end + 1
	}
	return unescapeDollar(b.String()), nil
}

func closingBrace(s string, from int) (int, bool) {
	depth := 1
	for j := from; j < len(s); j++ {
		switch {
		case s[j] == '$' && j+1 < len(s) && s[j+1] == '{':
			depth++
			j++
		case s[j] == '}':
			depth--
			if depth == 0 {
				return j, true
			}
		}
	}
	return len(s), false
}

func splitVarName(body string) (name, rest string) {
	n := 0
	for n < len(body) {
		c := body[n]
		if c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (n > 0 && c >= '0' && c <= '9') {
			n++
			continue
		}
		break
	}
	return body[:n], body[n:]
}

func expandVar(name, rest string, vars map[string]string, warn func(string), depth int) (string, error) {
	val, set := vars[name]
	nonEmpty := set && val != ""
	if rest == "" {
		if set {
			return val, nil
		}
		warn(fmt.Sprintf(unsetVarFormat, name))
		return "${" + name + "}", nil
	}
	op, arg := rest[:1], rest[1:]
	colon := false
	if op == ":" && len(arg) > 0 {
		colon, op, arg = true, arg[:1], arg[1:]
	}
	present := set
	if colon {
		present = nonEmpty
	}
	switch op {
	case "-":
		if present {
			return val, nil
		}
		return interpolateDepth(arg, vars, warn, depth+1, name)
	case "+":
		if present {
			return interpolateDepth(arg, vars, warn, depth+1, name)
		}
		return "", nil
	case "?":
		if present {
			return val, nil
		}
		if arg == "" {
			return "", fmt.Errorf("required variable %s is missing a value", name)
		}
		return "", fmt.Errorf("required variable %s is missing a value: %s", name, arg)
	}
	return "${" + name + rest + "}", nil
}

func (f *File) ResolveMagicVars(vars map[string]string) (map[string]string, []string, error) {
	resolved := make(map[string]string, len(vars))
	var warnings []string
	for k, v := range vars {
		out, err := InterpolateValue(v, vars, func(w string) { warnings = append(warnings, w) })
		if err != nil {
			return nil, nil, err
		}
		resolved[k] = out
	}
	return resolved, warnings, nil
}

func (f *File) ResolveServiceMagicVars(svc *Service, appID, tenantID, domain, internalSecret string) error {
	mwVars := map[string]string{
		"MW_APP_ID":          appID,
		"MW_TENANT_ID":       tenantID,
		"MW_DOMAIN":          domain,
		"MW_INTERNAL_SECRET": internalSecret,
	}
	var warnings []string
	for k, v := range svc.Environment {
		out, err := InterpolateValue(v, mwVars, func(w string) { warnings = append(warnings, w) })
		if err != nil {
			return err
		}
		svc.Environment[k] = out
	}
	for _, envFile := range svc.EnvFiles {
		if envFile.Path != "" {
			resolved, w, err := f.ResolveMagicVars(map[string]string{})
			if err != nil {
				return err
			}
			warnings = append(warnings, w...)
			_ = resolved
		}
	}
	return nil
}

func (f *File) TranslateMagicVars(appID, tenantID, domain, internalSecret string) (Translation, error) {
	t := Translation{}
	cache := map[string]string{}
	seenGen, seenHost, seenBad := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var firstErr error

	resolve := func(m MagicVar, raw string) (string, bool) {
		switch m.Kind {
		case "APP_ID":
			if !seenHost["app_id"] {
				seenHost["app_id"] = true
				t.Hosts = append(t.Hosts, appID)
			}
			return appID, true
		case "TENANT_ID":
			if !seenHost["tenant_id"] {
				seenHost["tenant_id"] = true
				t.Hosts = append(t.Hosts, tenantID)
			}
			return tenantID, true
		case "DOMAIN":
			if !seenHost["domain"] {
				seenHost["domain"] = true
				t.Hosts = append(t.Hosts, domain)
			}
			return domain, true
		case "INTERNAL_SECRET":
			if !seenHost["internal_secret"] {
				seenHost["internal_secret"] = true
				t.Hosts = append(t.Hosts, internalSecret)
			}
			return internalSecret, true
		}
		if m.Generatable {
			ck := m.Kind + "_" + m.Key
			if v, ok := cache[ck]; ok {
				return v, true
			}
			v, err := GenerateValue(m.Kind, m.Length)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return "", false
			}
			cache[ck] = v
			if !seenGen[ck] {
				seenGen[ck] = true
				t.Generated = append(t.Generated, "MW_"+m.Kind+"_"+m.Key)
			}
			return v, true
		}
		if m.HasDefault {
			return m.Default, true
		}
		if !seenBad[raw] {
			seenBad[raw] = true
			t.Unsupported = append(t.Unsupported, raw)
		}
		return "", false
	}

	src := ""
	for _, svc := range f.Services {
		for k, v := range svc.Environment {
			src += k + "=" + v + "\n"
		}
	}

	src = magicVarPattern.ReplaceAllStringFunc(src, func(tok string) string {
		vars := FindMagicVars(tok)
		if len(vars) != 1 {
			return tok
		}
		if v, ok := resolve(vars[0], strings.Trim(tok, "${}")); ok {
			return v
		}
		return tok
	})

	if firstErr != nil {
		return Translation{}, firstErr
	}
	t.Compose = src
	return t, nil
}

type Translation struct {
	Compose     string
	Generated   []string
	Hosts       []string
	Unsupported []string
}
