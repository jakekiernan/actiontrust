package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jakekiernan/actiontrust/internal/collect"
	"github.com/jakekiernan/actiontrust/internal/graph"
	"github.com/jakekiernan/actiontrust/internal/rules"
)

// RunOrg scans every repository fixture under OrgDir against one cloud plan.
// Each subdirectory must be a GitHub fixture directory. Orphan roles are
// decided after every repository has been matched, so a role used by one
// repository is not reported leftover while another repository is scanned.
func RunOrg(opts Options) (Result, error) {
	if opts.OrgDir == "" {
		return Result{}, fmt.Errorf("org fixture directory is required")
	}
	awsInv, gcpInv, err := loadCloud(opts)
	if err != nil {
		return Result{}, err
	}
	entries, err := os.ReadDir(opts.OrgDir)
	if err != nil {
		return Result{}, err
	}
	var dirs []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dirs = append(dirs, entry.Name())
	}
	sort.Strings(dirs)
	if len(dirs) == 0 {
		return Result{}, fmt.Errorf("org fixture directory has no repository fixtures")
	}

	var findings []rules.Finding
	var matches []graph.RoleMatch
	var fixes []Result
	var last graph.GitHubInventory
	for _, name := range dirs {
		dir := filepath.Join(opts.OrgDir, name)
		github, err := collect.ReadGitHub(collect.GitHubOptions{FixtureDir: dir})
		if err != nil {
			return Result{}, fmt.Errorf("%s: %w", name, err)
		}
		part := evaluateInventory(github, rolesForRepo(awsInv, github.Repository), gcpInv)
		for _, finding := range part.Findings {
			if finding.RuleID == "AT009" {
				continue
			}
			findings = append(findings, finding)
		}
		matches = append(matches, part.Matches...)
		fixes = append(fixes, part)
		last = github
	}
	findings = dedupeTrustFindings(findings)
	findings = append(findings, rules.RankFindings(rules.OrphanFindings(awsInv, matches), awsInv.Roles)...)

	var mergedFixes Result
	for _, part := range fixes {
		mergedFixes.Fixes = append(mergedFixes.Fixes, part.Fixes...)
	}
	return Result{
		Snapshot: collect.Snapshot{AWS: awsInv, GCP: gcpInv, GitHub: last},
		Matches:  matches,
		Findings: findings,
		Fixes:    mergedFixes.Fixes,
	}, nil
}

func rolesForRepo(aws graph.Inventory, repo graph.Repository) graph.Inventory {
	out := aws
	out.Roles = nil
	for _, role := range aws.Roles {
		if roleRelevant(role, repo) {
			out.Roles = append(out.Roles, role)
		}
	}
	return out
}

func roleRelevant(role graph.CloudRole, repo graph.Repository) bool {
	if role.Trust.Unknown {
		return true
	}
	sawSub := false
	for _, stmt := range role.Trust.Statements {
		for _, cond := range stmt.Conditions {
			if !strings.HasSuffix(cond.Key, ":sub") && cond.Key != "sub" {
				continue
			}
			for _, value := range cond.Values {
				sawSub = true
				if subRelevant(value, repo) {
					return true
				}
			}
		}
	}
	return !sawSub
}

func subRelevant(value string, repo graph.Repository) bool {
	if repo.FullName() == "" {
		return true
	}
	if strings.ContainsAny(value, "*?") {
		if repo.SubClaimPrefix != "" && likePrefix(value, repo.SubClaimPrefix) {
			return true
		}
		name := repoNameFromSub(strings.ReplaceAll(strings.ReplaceAll(value, "*", ""), "?", ""))
		return name == "" || strings.EqualFold(name, repo.FullName())
	}
	name := repoNameFromSub(value)
	return name == "" || strings.EqualFold(name, repo.FullName())
}

func repoNameFromSub(sub string) string {
	sub = strings.TrimPrefix(sub, "repo:")
	if i := strings.Index(sub, ":"); i >= 0 {
		sub = sub[:i]
	}
	owner, rest, ok := strings.Cut(sub, "/")
	if !ok {
		return ""
	}
	if i := strings.Index(owner, "@"); i >= 0 {
		owner = owner[:i]
	}
	repo := rest
	if i := strings.Index(repo, "@"); i >= 0 {
		repo = repo[:i]
	}
	if owner == "" || repo == "" {
		return ""
	}
	return owner + "/" + repo
}

func likePrefix(pattern, prefix string) bool {
	// A subject pattern is relevant when its literal prefix can still match
	// this repository's current sub_claim_prefix.
	for i := 0; i < len(pattern) && i < len(prefix); i++ {
		if pattern[i] == '*' || pattern[i] == '?' {
			return true
		}
		if pattern[i] != prefix[i] {
			return false
		}
	}
	return true
}

func dedupeTrustFindings(findings []rules.Finding) []rules.Finding {
	seen := map[string]bool{}
	out := make([]rules.Finding, 0, len(findings))
	for _, finding := range findings {
		if finding.Workflow != "" {
			out = append(out, finding)
			continue
		}
		key := finding.RuleID + "\x1f" + finding.RoleARN + "\x1f" + finding.Evidence + "\x1f" + finding.Description + "\x1f" + finding.Reason
		if finding.RuleID == "AT015" && finding.RoleARN == "" {
			key += "\x1f" + finding.Repository
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		if finding.RoleARN != "" {
			finding.Repository = ""
		}
		out = append(out, finding)
	}
	return out
}
