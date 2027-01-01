package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

// ProposeFixes emits trust-policy diffs for roles with a known intended deploy path.
func ProposeFixes(github graph.GitHubInventory, aws graph.Inventory, matches []graph.RoleMatch) []Fix {
	var out []Fix
	for _, role := range aws.Roles {
		intended, ok := intendedClaim(matches, role.ARN.Value)
		if !ok {
			continue
		}
		if intended.SubUnknown || intended.AudUnknown || intended.Sub == "" {
			continue
		}
		diff, changed := tightenTrust(role, intended, github.Repository)
		if !changed {
			continue
		}
		out = append(out, Fix{
			RoleARN: role.ARN.Value,
			Diff:    diff,
			Note:    "Proposed IAM trust change. Environment and branch protections are unchanged.",
		})
	}
	return out
}

func intendedClaim(matches []graph.RoleMatch, roleARN string) (graph.ClaimSet, bool) {
	var found graph.ClaimSet
	ok := false
	for _, match := range matches {
		if match.RoleARN != roleARN || match.Result != graph.MatchAllow {
			continue
		}
		if match.Claim.Environment == "" && match.Claim.JobID != "deploy" && match.Claim.JobID != "release" {
			continue
		}
		if match.Claim.ReachabilityUnknown || match.Claim.SubUnknown {
			return graph.ClaimSet{}, false
		}
		found = match.Claim
		ok = true
	}
	return found, ok
}

func tightenTrust(role graph.CloudRole, claim graph.ClaimSet, repo graph.Repository) (string, bool) {
	if role.Trust.Unknown || len(role.Trust.Statements) == 0 {
		return "", false
	}
	before, err := json.MarshalIndent(policyView(role), "", "  ")
	if err != nil {
		return "", false
	}
	afterPolicy := policyView(role)
	changed := false
	for i, stmt := range afterPolicy.Statement {
		if !strings.EqualFold(stmt.Effect, "Allow") {
			continue
		}
		if stmt.Condition == nil {
			stmt.Condition = map[string]map[string]any{}
		}
		eq := stmt.Condition["StringEquals"]
		if eq == nil {
			eq = map[string]any{}
		}
		delete(stmt.Condition, "StringLike")
		eq["token.actions.githubusercontent.com:sub"] = claim.Sub
		if claim.Aud != "" {
			eq["token.actions.githubusercontent.com:aud"] = claim.Aud
		}
		if claim.RepositoryID != "" {
			eq["token.actions.githubusercontent.com:repository_id"] = claim.RepositoryID
		}
		if claim.RepositoryOwnerID != "" {
			eq["token.actions.githubusercontent.com:repository_owner_id"] = claim.RepositoryOwnerID
		}
		stmt.Condition["StringEquals"] = eq
		afterPolicy.Statement[i] = stmt
		changed = true
	}
	if !changed {
		return "", false
	}
	after, err := json.MarshalIndent(afterPolicy, "", "  ")
	if err != nil {
		return "", false
	}
	if string(before) == string(after) {
		return "", false
	}
	_ = repo
	return unifiedDiff("assume_role_policy.json", string(before), string(after)), true
}

type policyJSON struct {
	Version   string          `json:"Version"`
	Statement []statementJSON `json:"Statement"`
}

type statementJSON struct {
	Effect    string                    `json:"Effect"`
	Principal map[string]any            `json:"Principal"`
	Action    any                       `json:"Action"`
	Condition map[string]map[string]any `json:"Condition,omitempty"`
}

func policyView(role graph.CloudRole) policyJSON {
	out := policyJSON{Version: "2012-10-17"}
	for _, stmt := range role.Trust.Statements {
		item := statementJSON{
			Effect: stmt.Effect,
			Principal: map[string]any{
				"Federated": stmt.Principals.Federated,
			},
			Action:    stmt.Actions,
			Condition: map[string]map[string]any{},
		}
		if len(stmt.Actions) == 1 {
			item.Action = stmt.Actions[0]
		}
		for _, cond := range stmt.Conditions {
			if item.Condition[cond.Operator] == nil {
				item.Condition[cond.Operator] = map[string]any{}
			}
			if len(cond.Values) == 1 {
				item.Condition[cond.Operator][cond.Key] = cond.Values[0]
			} else {
				item.Condition[cond.Operator][cond.Key] = cond.Values
			}
		}
		out.Statement = append(out.Statement, item)
	}
	return out
}

func unifiedDiff(name, before, after string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", name, name)
	for _, line := range strings.Split(strings.TrimSuffix(before, "\n"), "\n") {
		fmt.Fprintf(&b, "-%s\n", line)
	}
	for _, line := range strings.Split(strings.TrimSuffix(after, "\n"), "\n") {
		fmt.Fprintf(&b, "+%s\n", line)
	}
	return b.String()
}
