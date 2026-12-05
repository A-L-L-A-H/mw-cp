package ui

import (
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestSPAHandlerRootServesIndexNoStore(t *testing.T) {
	h := SPAHandler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET / -> %d", w.Code)
	}
	if got := w.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Fatalf("root cache-control = %q", got)
	}
	if !strings.HasPrefix(strings.ToLower(w.Body.String()), "<!doctype html>") {
		t.Fatalf("root body not HTML: %q", w.Body.String()[:min(60, w.Body.Len())])
	}
}

// TestSPAHandlerSecurityHeaders pins the hardening every SPA response must
// carry: no framing, no MIME sniffing, no referrer leak, and a CSP that only
// trusts 'self' plus the hashed theme-init snippet.
func TestSPAHandlerSecurityHeaders(t *testing.T) {
	h := SPAHandler()
	for _, target := range []string{"/", "/index.html"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if got := w.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Fatalf("%s X-Frame-Options = %q", target, got)
		}
		if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("%s X-Content-Type-Options = %q", target, got)
		}
		if got := w.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Fatalf("%s Referrer-Policy = %q", target, got)
		}
		csp := w.Header().Get("Content-Security-Policy")
		if strings.Contains(csp, "unsafe-eval") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
			t.Fatalf("%s CSP grants script unsafe-*: %q", target, csp)
		}
		if !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "object-src 'none'") {
			t.Fatalf("%s CSP missing frame/object denial: %q", target, csp)
		}
		if !strings.Contains(csp, "'sha256-") {
			t.Fatalf("%s CSP has no hash for the inline theme-init script: %q", target, csp)
		}
	}
}

// TestContentSecurityPolicyHashesExactInlineScript recomputes the CSP hash
// independently from dist/index.html and asserts the served policy matches.
// A stale hash would make the browser refuse the theme-init script.
func TestContentSecurityPolicyHashesExactInlineScript(t *testing.T) {
	body, err := IndexHTML()
	if err != nil {
		t.Fatalf("IndexHTML: %v", err)
	}
	re := regexp.MustCompile(`<script>([\s\S]*?)</script>`)
	matches := re.FindAllSubmatch(body, -1)
	if len(matches) == 0 {
		t.Fatal("dist/index.html has no inline theme-init script to hash")
	}
	csp := contentSecurityPolicy()
	for i, m := range matches {
		sum := sha256.Sum256(m[1])
		want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if !strings.Contains(csp, want) {
			t.Fatalf("inline script #%d hash %s missing from CSP %q", i, want, csp)
		}
	}
	if strings.Count(csp, "'sha256-") != len(matches) {
		t.Fatalf("CSP carries %d script hashes, index has %d inline scripts: %q", strings.Count(csp, "'sha256-"), len(matches), csp)
	}
}

func TestSPAHandlerAssetImmutable(t *testing.T) {
	// Probe the real embedded dist for any asset file; when present, its cache
	// header must be immutable.
	entries, err := fs.ReadDir(FS(), "assets")
	if err != nil || len(entries) == 0 {
		t.Skip("no assets in embedded dist")
	}
	name := "assets/" + entries[0].Name()
	h := SPAHandler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+name, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /%s -> %d", name, w.Code)
	}
	if got := w.Header().Get("Cache-Control"); !strings.Contains(got, "immutable") {
		t.Fatalf("asset cache-control = %q", got)
	}
}

func TestSPAHandlerUnknownGetFallsBackToIndex(t *testing.T) {
	h := SPAHandler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/#/deploy", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("unknown GET -> %d", w.Code)
	}
	if got := w.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Fatalf("fallback cache-control = %q", got)
	}
}

func TestSPAHandlerRejectsMutation(t *testing.T) {
	h := SPAHandler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("POST / -> %d, want 404", w.Code)
	}
}
