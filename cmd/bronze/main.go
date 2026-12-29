// Command bronze is the unified single-binary entrypoint for the Bronze financial webhook hub.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/living-metal/bronze/internal/cli"
)

func main() {
	if err := cli.NewRootCmd().ExecuteContext(context.Background()); err != nil {
		if _, fErr := fmt.Fprintf(os.Stderr, "error: %v\n", err); fErr != nil {
			os.Exit(1)
		}
		os.Exit(1)
	}
}
