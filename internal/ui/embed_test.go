// Package ui provides tests for the embedded Vite build re-export.
package ui

import (
	"strings"
	"testing"
)

// TestFS_NotNil ensures the re-exported filesystem is initialized.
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
	// Basic sanity: it's HTML (case-insensitive check)
	lower := strings.ToLower(string(data))
	if len(data) < 15 || lower[:15] != "<!doctype html>" {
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

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
