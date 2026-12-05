// Package ui provides tests for the embedded Vite build.
package ui

import (
	"io/fs"
	"strings"
	"testing"
)

// TestFS_NotNil ensures the embedded filesystem is initialized.
func TestFS_NotNil(t *testing.T) {
	fs := FS()
	if fs == nil {
		t.Fatal("FS() returned nil")
	}
}

// TestIndexHTML_Exists proves dist/index.html is served from the embedded build.
func TestIndexHTML_Exists(t *testing.T) {
	data, err := IndexHTML()
	if err != nil {
		t.Fatalf("IndexHTML() failed: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("IndexHTML() returned empty content")
	}
	// Basic sanity: it's HTML
	if len(data) < 15 || !strings.HasPrefix(strings.ToLower(string(data[:15])), "<!doctype html>") {
		t.Fatalf("IndexHTML() does not appear to be HTML: %q", data[:min(100, len(data))])
	}
}

// TestOpen_IndexHTML opens index.html via FS interface.
func TestOpen_IndexHTML(t *testing.T) {
	f, err := Open("index.html")
	if err != nil {
		t.Fatalf("Open(index.html) failed: %v", err)
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if stat.Size() == 0 {
		t.Fatal("index.html is empty")
	}
}

// TestIndexHTMLIsViteBuild proves dist/index.html is the React entry, not the
// legacy console copied through: it must mount into #root and reference hashed
// assets that actually exist in the embedded dist.
func TestIndexHTMLIsViteBuild(t *testing.T) {
	data, err := IndexHTML()
	if err != nil {
		t.Fatalf("IndexHTML() failed: %v", err)
	}
	html := string(data)
	if !strings.Contains(html, `id="root"`) {
		t.Fatal("dist/index.html has no #root mount point; Vite did not build the React entry")
	}
	if !strings.Contains(html, "/assets/index-") {
		t.Fatal("dist/index.html references no hashed /assets/index-* bundle")
	}
	entries, err := fs.ReadDir(FS(), "assets")
	if err != nil || len(entries) == 0 {
		t.Fatalf("embedded dist has no assets directory: %v", err)
	}
	if len(data) > 16*1024 {
		t.Fatalf("dist/index.html is %d bytes; the legacy console leaked into the Vite entry", len(data))
	}
}

// TestLegacyIndexHTMLIsNotViteBuild guards the rollback surface: the legacy
// console must stay the self-contained vanilla page, never the React shell.
func TestLegacyIndexHTMLIsNotViteBuild(t *testing.T) {
	data := LegacyIndexHTML()
	if len(data) == 0 {
		t.Fatal("LegacyIndexHTML() returned empty content")
	}
	html := string(data)
	if strings.Contains(html, `id="root"`) || strings.Contains(html, "/assets/index-") {
		t.Fatal("legacy console unexpectedly looks like the Vite build")
	}
	vite, err := IndexHTML()
	if err != nil {
		t.Fatalf("IndexHTML() failed: %v", err)
	}
	if string(data) == string(vite) {
		t.Fatal("legacy console and Vite build are byte-identical")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
