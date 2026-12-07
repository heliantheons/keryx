package main

import (
	"fmt"
	"os"

	"github.com/heliantheons/keryx/internal/server"
)

func main() {
	if err := server.RunFromEnv(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
