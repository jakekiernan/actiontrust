// Command actiontrust finds GitHub Actions OIDC trust that grants real cloud
// permissions through weak repository, environment, or branch protections.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jakekiernan/actiontrust/internal/report"
	"github.com/jakekiernan/actiontrust/internal/rules"
	"github.com/jakekiernan/actiontrust/internal/scan"
)

var version = "0.0.0-dev"

const (
	exitOK      = 0
	exitFinding = 1
	exitUsage   = 2
)

const usage = `actiontrust finds over-permissive trust between GitHub Actions and cloud OIDC roles.

Usage:
  actiontrust [--help]
  actiontrust version
  actiontrust scan --github-dir DIR [--plan PATH] [--aws] [--format text|json|sarif] [--baseline PATH]
  actiontrust scan --org-dir DIR [--plan PATH] [--aws] [--format text|json|sarif] [--baseline PATH]
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return writeUsage(stdout, stderr)
	}
	switch args[0] {
	case "-h", "--help", "help":
		return writeUsage(stdout, stderr)
	case "version", "--version":
		if _, err := fmt.Fprintln(stdout, "actiontrust "+version); err != nil {
			return writeStderr(stderr, "actiontrust: write failed\n")
		}
		return exitOK
	case "scan":
		return runScan(args[1:], stdout, stderr)
	default:
		return writeUsageError(stderr, fmt.Sprintf("unknown command %q", args[0]))
	}
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	plan := fs.String("plan", "", "terraform plan JSON")
	githubDir := fs.String("github-dir", "", "offline GitHub fixture directory")
	orgDir := fs.String("org-dir", "", "directory of per-repository GitHub fixture directories")
	liveAWS := fs.Bool("aws", false, "read live IAM with the default AWS credential chain")
	format := fs.String("format", "text", "text, json, or sarif")
	baseline := fs.String("baseline", "", "SARIF baseline; fail only on new or worsened findings")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if (*githubDir == "") == (*orgDir == "") {
		return writeUsageError(stderr, "scan requires exactly one of --github-dir or --org-dir")
	}
	if *plan == "" && !*liveAWS {
		return writeUsageError(stderr, "scan requires --plan or --aws")
	}
	if *plan != "" && *liveAWS {
		return writeUsageError(stderr, "scan accepts --plan or --aws, not both")
	}
	result, err := scan.Run(scan.Options{PlanPath: *plan, GitHubDir: *githubDir, OrgDir: *orgDir, LiveAWS: *liveAWS})
	if err != nil {
		return writeUsageError(stderr, err.Error())
	}
	findings := result.Findings
	gateNewOnly := false
	if *baseline != "" {
		idx, baseErr := report.ReadBaseline(*baseline)
		if baseErr != nil {
			return writeUsageError(stderr, baseErr.Error())
		}
		diff := report.DiffBaseline(findings, idx)
		findings = diff.Findings
		gateNewOnly = true
	}
	doc := report.Document{Findings: findings, Fixes: result.Fixes}
	switch *format {
	case "text":
		err = report.WriteText(stdout, doc)
	case "json":
		err = report.WriteJSON(stdout, doc)
	case "sarif":
		err = report.WriteSARIF(stdout, doc)
	default:
		return writeUsageError(stderr, "format must be text, json, or sarif")
	}
	if err != nil {
		return writeUsageError(stderr, err.Error())
	}
	for _, finding := range findings {
		if gateNewOnly {
			if finding.BaselineState == "new" || finding.BaselineState == "updated" {
				return exitFinding
			}
			continue
		}
		if finding.Severity == rules.SeverityHigh && finding.Match == "allow" {
			return exitFinding
		}
	}
	return exitOK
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
