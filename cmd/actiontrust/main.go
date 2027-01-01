// Command actiontrust finds GitHub Actions OIDC trust that grants real cloud
// permissions through weak repository, environment, or branch protections.
//
// Milestone 0 ships a compiling CLI stub. Collectors, graph construction,
// rules, and reports are implemented in later milestones.
package main

import (
	"fmt"
	"io"
	"os"
)

const (
	exitOK    = 0
	exitUsage = 2
)

const usage = `actiontrust finds over-permissive trust between GitHub Actions and cloud OIDC roles.

Usage:
  actiontrust [--help]
  actiontrust version

Milestone 0 is a design and skeleton release. Scanning is not implemented yet.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return writeUsage(stdout, stderr)
	}
	if len(args) > 1 {
		return writeUsageError(stderr, "expected at most one argument")
	}

	switch args[0] {
	case "-h", "--help", "help":
		return writeUsage(stdout, stderr)
	case "version", "--version":
		if _, err := fmt.Fprintln(stdout, "actiontrust 0.0.0-milestone0"); err != nil {
			return writeStderr(stderr, "actiontrust: write failed\n")
		}
		return exitOK
	default:
		return writeUsageError(stderr, fmt.Sprintf("unknown command %q", args[0]))
	}
}

func writeUsage(stdout, stderr io.Writer) int {
	if _, err := fmt.Fprint(stdout, usage); err != nil {
		return writeStderr(stderr, "actiontrust: write failed\n")
	}
	return exitOK
}

func writeUsageError(stderr io.Writer, msg string) int {
	if _, err := fmt.Fprintf(stderr, "actiontrust: %s\n\n%s", msg, usage); err != nil {
		return exitUsage
	}
	return exitUsage
}

func writeStderr(stderr io.Writer, msg string) int {
	_, _ = fmt.Fprint(stderr, msg)
	return exitUsage
}
