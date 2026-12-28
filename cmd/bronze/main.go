// Command bronze runs the Bronze financial webhook hub CLI.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/living-metal/bronze/internal/buildinfo"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return writeUsage(stdout, stderr)
	}

	switch args[0] {
	case "version", "--version", "-v":
		if _, err := fmt.Fprintln(stdout, buildinfo.Current().String()); err != nil {
			writeErr(stderr, err)
			return 1
		}
		return 0
	case "help", "--help", "-h":
		return writeUsage(stdout, stderr)
	default:
		if _, err := fmt.Fprintf(stderr, "bronze: unknown command %q\n", args[0]); err != nil {
			return 1
		}
		return 2
	}
}

func writeUsage(stdout, stderr io.Writer) int {
	const usage = `bronze — financial webhook hub

Usage:
  bronze <command>

Commands:
  version   Print binary version metadata
  help      Show this help message
`
	if _, err := io.WriteString(stdout, usage); err != nil {
		writeErr(stderr, err)
		return 1
	}
	return 0
}

func writeErr(stderr io.Writer, err error) {
	if _, fErr := fmt.Fprintf(stderr, "bronze: %v\n", err); fErr != nil {
		return
	}
}
