package ui

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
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
