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
	OrgDir    string
	Owner     string
	Repo      string
	Token     string
	GitHubURL string
	LiveAWS   bool
}

// Run collects inputs, matches claims, and evaluates rules.
func Run(opts Options) (Result, error) {
	if opts.OrgDir != "" {
		return RunOrg(opts)
	}
	awsInv, gcpInv, err := loadCloud(opts)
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
	return evaluateInventory(github, awsInv, gcpInv), nil
}

func loadCloud(opts Options) (graph.Inventory, graph.GCPInventory, error) {
	if opts.LiveAWS {
		client, err := collect.NewIAMClient(context.Background())
		if err != nil {
			return graph.Inventory{}, graph.GCPInventory{}, err
		}
		awsInv, err := collect.ReadAWSIAM(context.Background(), client)
		if err != nil {
			return graph.Inventory{}, graph.GCPInventory{}, err
		}
		return awsInv, graph.GCPInventory{}, nil
	}
	if opts.PlanPath == "" {
		return graph.Inventory{}, graph.GCPInventory{}, fmt.Errorf("terraform plan path is required")
	}
	plan, err := os.Open(opts.PlanPath)
	if err != nil {
		return graph.Inventory{}, graph.GCPInventory{}, err
	}
	defer plan.Close()
	parsed, err := collect.ParseTerraformPlan(plan)
	if err != nil {
		return graph.Inventory{}, graph.GCPInventory{}, err
	}
	return parsed.AWS, parsed.GCP, nil
}

func evaluateInventory(github graph.GitHubInventory, awsInv graph.Inventory, gcpInv graph.GCPInventory) Result {
	matches := graph.Correlate(github, awsInv)
	findings := rules.RankFindings(rules.Evaluate(github, awsInv, matches), awsInv.Roles)
	findings = append(findings, rules.RankFindings(rules.EvaluateGCP(gcpInv, github), awsInv.Roles)...)
	repo := github.Repository.FullName()
	for i := range findings {
		if findings[i].Repository == "" {
			findings[i].Repository = repo
		}
	}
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
	}
}
