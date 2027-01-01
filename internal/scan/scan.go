// Package scan wires collectors, claim matching, and rules.
package scan

import (
	"context"
	"fmt"
	"os"

	"github.com/jakekiernan/actiontrust/internal/collect"
	"github.com/jakekiernan/actiontrust/internal/graph"
	"github.com/jakekiernan/actiontrust/internal/migrate"
	"github.com/jakekiernan/actiontrust/internal/report"
	"github.com/jakekiernan/actiontrust/internal/rules"
)

// Result is one offline or live scan.
type Result struct {
	Snapshot  collect.Snapshot  `json:"snapshot"`
	Matches   []graph.RoleMatch `json:"matches"`
	Findings  []rules.Finding   `json:"findings"`
	Fixes     []report.Fix      `json:"fixes,omitempty"`
	Migration migrate.Plan      `json:"migration,omitempty"`
}

// Options selects fixture or API inputs.
type Options struct {
	PlanPath  string
	GitHubDir string
	Owner     string
	Repo      string
	Token     string
	GitHubURL string
	LiveAWS   bool
}

// Run collects inputs, matches claims, and evaluates rules.
func Run(opts Options) (Result, error) {
	var awsInv graph.Inventory
	var gcpInv graph.GCPInventory
	if opts.LiveAWS {
		client, err := collect.NewIAMClient(context.Background())
		if err != nil {
			return Result{}, err
		}
		awsInv, err = collect.ReadAWSIAM(context.Background(), client)
		if err != nil {
			return Result{}, err
		}
	} else {
		if opts.PlanPath == "" {
			return Result{}, fmt.Errorf("terraform plan path is required")
		}
		plan, err := os.Open(opts.PlanPath)
		if err != nil {
			return Result{}, err
		}
		defer plan.Close()
		parsed, err := collect.ParseTerraformPlan(plan)
		if err != nil {
			return Result{}, err
		}
		awsInv = parsed.AWS
		gcpInv = parsed.GCP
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
	matches := graph.Correlate(github, awsInv)
	findings := rules.RankFindings(rules.Evaluate(github, awsInv, matches), awsInv.Roles)
	findings = append(findings, rules.EvaluateGCP(gcpInv, github)...)
	fixes := report.ProposeFixes(github, awsInv, matches)
	migration, err := migrate.Subjects(github.Repository, awsInv)
	if err != nil {
		migration = migrate.Plan{}
	}
	return Result{
		Snapshot:  collect.Snapshot{AWS: awsInv, GCP: gcpInv, GitHub: github},
		Matches:   matches,
		Findings:  findings,
		Fixes:     fixes,
		Migration: migration,
	}, nil
}
