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
		fmt.Fprint(stdout, usage)
		return 0
	}

	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "version":
		fmt.Fprintln(stdout, "actiontrust 0.0.0-milestone0")
		return 0
	default:
		fmt.Fprintf(stderr, "actiontrust: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}
