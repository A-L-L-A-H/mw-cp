package main

import (
	"os"

	"moonwitness-control-plane/internal/cli"
)

func main() { os.Exit(cli.Execute("mwctl", os.Args[1:])) }
