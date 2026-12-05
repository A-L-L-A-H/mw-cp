// Package ui re-exports the embedded Vite build from mw-cp/ui and provides
// the React SPA HTTP handler used by the v2.1 activation path.
package ui

import (
	"io/fs"
	"net/http"
	"path"
	"strings"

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

// SPAHandler serves the embedded Vite build with the cache and fallback
// semantics required by the v2.1 activation contract (§4). It is only
// registered when MW_ENABLE_V21_ACTIVATION=on and MW_ENABLE_MWUI_EMBEDDED=on.
func SPAHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}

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
