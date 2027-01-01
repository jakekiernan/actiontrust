// Package scan wires collectors, claim matching, and rules.
package scan

import (
	"fmt"
	"os"

	"github.com/jakekiernan/actiontrust/internal/collect"
	"github.com/jakekiernan/actiontrust/internal/graph"
	"github.com/jakekiernan/actiontrust/internal/report"
	"github.com/jakekiernan/actiontrust/internal/rules"
)

// Result is one offline or live scan.
type Result struct {
	Snapshot collect.Snapshot  `json:"snapshot"`
	Matches  []graph.RoleMatch `json:"matches"`
	Findings []rules.Finding   `json:"findings"`
	Fixes    []report.Fix      `json:"fixes,omitempty"`
}

// Options selects fixture or API inputs.
type Options struct {
	PlanPath  string
	GitHubDir string
	Owner     string
	Repo      string
	Token     string
	GitHubURL string
}

// Run collects inputs, matches claims, and evaluates rules.
func Run(opts Options) (Result, error) {
	if opts.PlanPath == "" {
		return Result{}, fmt.Errorf("terraform plan path is required")
	}
	plan, err := os.Open(opts.PlanPath)
	if err != nil {
		return Result{}, err
	}
	defer plan.Close()
	aws, err := collect.ParseTerraformPlan(plan)
	if err != nil {
		return Result{}, err
	}
	github, err := collect.ReadGitHub(collect.GitHubOptions{
		Owner:      opts.Owner,
		Repo:       opts.Repo,
		Token:      opts.Token,
		BaseURL:    opts.GitHubURL,
		FixtureDir: opts.GitHubDir,
	})
	if err != nil {
		return Result{}, err
	}
	matches := graph.Correlate(github, aws.AWS)
	findings := rules.RankFindings(rules.Evaluate(github, aws.AWS, matches), aws.AWS.Roles)
	fixes := report.ProposeFixes(github, aws.AWS, matches)
	return Result{
		Snapshot: collect.Snapshot{AWS: aws.AWS, GitHub: github},
		Matches:  matches,
		Findings: findings,
		Fixes:    fixes,
	}, nil
}
