//go:build tools

// Package tools pins build-time dependencies for Ent code generation.
// The `tools` build tag keeps these out of production binaries while
// `go mod tidy` still retains them in go.mod/go.sum.
package tools

import (
	_ "ariga.io/atlas/sql/sqltool"
	_ "entgo.io/ent/cmd/ent"
	_ "entgo.io/ent/entc"
	_ "entgo.io/ent/entc/gen"
	_ "github.com/spf13/cobra"
)
