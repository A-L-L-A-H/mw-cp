// Package ui re-exports the embedded Vite build from mw-cp/ui and provides
// the React SPA HTTP handler used by the v2.1 activation path.
package ui

import (
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
	"sync"

	rootui "moonwitness-control-plane/ui"
)

// FS returns the embedded Vite output rooted at the dist directory.
func FS() fs.FS {
	return rootui.FS()
}

// IndexHTML returns dist/index.html from the embedded build.
func IndexHTML() ([]byte, error) {
	return rootui.IndexHTML()
}

// Open opens a file relative to the embedded dist root.
func Open(name string) (fs.File, error) {
	return rootui.Open(name)
}

// LegacyIndexHTML returns the pre-React vanilla console (ui/legacy/index.html)
// embedded in the same binary. It is only served via MW_LEGACY_UI_FALLBACK.
func LegacyIndexHTML() []byte {
	return rootui.LegacyIndexHTML()
}

// inlineScriptRe matches only attribute-less <script> elements: the theme-init
// snippet Vite inlines into <head>. Module scripts carry a src attribute and
// are covered by 'self'.
var inlineScriptRe = regexp.MustCompile(`<script>([\s\S]*?)</script>`)

var (
	cspOnce  sync.Once
	cspValue string
)

// contentSecurityPolicy derives the script-src hashes from the exact inline
// script bytes served in dist/index.html, so the policy cannot drift from the
// embedded artifact. An unreadable index yields a policy with no inline
// allowance; the index itself is then unavailable anyway.
func contentSecurityPolicy() string {
	cspOnce.Do(func() {
		directives := "default-src 'self'; script-src 'self'"
		if body, err := IndexHTML(); err == nil {
			for _, m := range inlineScriptRe.FindAllSubmatch(body, -1) {
				sum := sha256.Sum256(m[1])
				directives += " 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
			}
		}
		cspValue = directives +
			"; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'" +
			"; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
	})
	return cspValue
}

// SPAHandler serves the embedded Vite build with the cache and fallback
// semantics required by the v2.1 activation contract (§4). It is only
// registered when MW_ENABLE_V21_ACTIVATION=on and MW_ENABLE_MWUI_EMBEDDED=on.
func SPAHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}

		// Same hardening as the legacy console in paas_ui.go. The Vite build
		// loads no remote origin, so nothing outside 'self' is granted.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", contentSecurityPolicy())

		rel := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if rel == "." || rel == "" {
			serveIndex(w, r)
			return
		}

		// Hashed assets are immutable; serve the exact file from the embedded FS.
		if strings.HasPrefix(rel, "assets/") {
			if _, err := fs.Stat(FS(), rel); err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			http.ServeFileFS(w, r, FS(), rel)
			return
		}

		// Known static files (favicon, etc.) at the root: serve them directly.
		if f, err := FS().Open(rel); err == nil {
			_ = f.Close()
			w.Header().Set("Cache-Control", "no-store")
			http.ServeFileFS(w, r, FS(), rel)
			return
		}

		// Unknown GET/HEAD path -> SPA fallback so the client router can handle it.
		serveIndex(w, r)
	})
}

func serveIndex(w http.ResponseWriter, r *http.Request) {
	body, err := IndexHTML()
	if err != nil {
		http.Error(w, "index.html unavailable", http.StatusNotFound)
		return
	}
	w.Header().Set("Cache-Control", "no-store, must-revalidate")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
