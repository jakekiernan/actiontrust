// Package migrate proposes a dual-accept window from legacy to immutable subjects.
package migrate

import (
	"fmt"
	"strings"

	"github.com/jakekiernan/actiontrust/internal/graph"
	"github.com/jakekiernan/actiontrust/internal/report"
)

// Plan is a set of trust-policy diffs that accept both subject formats.
type Plan struct {
	Fixes []report.Fix `json:"fixes"`
}

// Subjects returns the dual-accept window for a repository moving to immutable subjects.
func Subjects(repo graph.Repository, aws graph.Inventory) (Plan, error) {
	if !repo.SubjectKnown || repo.ID == 0 || repo.OwnerID == 0 || repo.FullName() == "" {
		return Plan{}, fmt.Errorf("repository IDs and current subject prefix are required")
	}
	legacy := "repo:" + repo.FullName()
	immutable := fmt.Sprintf("repo:%s@%d/%s@%d", repo.Owner, repo.OwnerID, repo.Name, repo.ID)
	var fixes []report.Fix
	for _, role := range aws.Roles {
		if role.Trust.Unknown {
			continue
		}
		diff, ok := dualAccept(role, legacy, immutable)
		if !ok {
			continue
		}
		fixes = append(fixes, report.Fix{
			RoleARN: role.ARN.Value,
			Diff:    diff,
			Note:    "Accept both legacy and immutable subjects until every producer emits the immutable prefix. Then drop the legacy value.",
		})
	}
	return Plan{Fixes: fixes}, nil
}

func dualAccept(role graph.CloudRole, legacy, immutable string) (string, bool) {
	changed := false
	var before, after []string
	before = append(before, "current trust subjects:")
	after = append(after, "transition trust subjects:")
	for _, stmt := range role.Trust.Statements {
		for _, cond := range stmt.Conditions {
			if !strings.Contains(cond.Key, ":sub") && cond.Key != "sub" {
				continue
			}
			for _, value := range cond.Values {
				before = append(before, value)
				next := value
				if strings.HasPrefix(value, legacy) && !strings.Contains(value, "@") {
					next = value + " | " + immutable + strings.TrimPrefix(value, legacy)
					changed = true
				}
				after = append(after, next)
			}
		}
	}
	if !changed {
		return "", false
	}
	var b strings.Builder
	b.WriteString("--- trust-subjects\n+++ trust-subjects\n")
	for _, line := range before {
		b.WriteString("-" + line + "\n")
	}
	for _, line := range after {
		b.WriteString("+" + line + "\n")
	}
	return b.String(), true
}
