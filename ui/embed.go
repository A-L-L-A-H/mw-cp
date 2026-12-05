// Package ui exposes the embedded Vite build output.
package ui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var embedded embed.FS

//go:embed legacy/index.html
var legacyHTML []byte

var distFS, distFSErr = fs.Sub(embedded, "dist")

// FS returns the embedded Vite output rooted at the dist directory.
func FS() fs.FS {
	return distFS
}

// IndexHTML returns dist/index.html from the embedded build.
func IndexHTML() ([]byte, error) {
	if distFSErr != nil {
		return nil, distFSErr
	}
	return fs.ReadFile(distFS, "index.html")
}

// Open opens a file relative to the embedded dist root.
func Open(name string) (fs.File, error) {
	if distFSErr != nil {
		return nil, distFSErr
	}
	return distFS.Open(name)
}

// LegacyIndexHTML returns the pre-React vanilla console that shipped with
// mw-cp v1.x. It is the rollback surface for MW_LEGACY_UI_FALLBACK and must
// never be confused with the Vite build in dist/index.html.
func LegacyIndexHTML() []byte {
	return legacyHTML
}
