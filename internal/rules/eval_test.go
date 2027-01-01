package rules

import (
	"testing"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

func TestEvaluateCoreRules(t *testing.T) {
	t.Parallel()

	github := graph.GitHubInventory{
		Repository: graph.Repository{
			Owner: "example-org", Name: "payments-api",
			SubClaimPrefix: "repo:example-org/payments-api", SubjectKnown: true,
		},
		Environments: []graph.Environment{{
			Name: "prod", Collected: true, CanAdminsBypass: true, CanAdminsBypassKnown: true,
		}},
	}
	role := graph.CloudRole{
		ARN: graph.StringField{Value: "arn:aws:iam::123456789012:role/payments-deploy"},
		Trust: graph.TrustPolicy{Statements: []graph.TrustStatement{{
			Effect:     "Allow",
			Principals: graph.Principal{Federated: []string{"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}},
			Actions:    []string{"sts:AssumeRoleWithWebIdentity"},
			Conditions: []graph.Condition{{
				Operator: "StringLike",
				Key:      "token.actions.githubusercontent.com:sub",
				Values:   []string{"repo:example-org/payments-api:*"},
			}},
		}}},
	}
	aws := graph.Inventory{Roles: []graph.CloudRole{role}}
	matches := []graph.RoleMatch{{
		RoleARN: role.ARN.Value,
		Result:  graph.MatchAllow,
		Claim: graph.ClaimSet{
			WorkflowPath:     "release.yml",
			JobID:            "deploy",
			Event:            "pull_request_target",
			Sub:              "repo:example-org/payments-api:environment:prod",
			Environment:      "prod",
			UntrustedTrigger: true,
		},
	}}
	findings := Evaluate(github, aws, matches)
	for _, id := range []string{"AT002", "AT003", "AT006", "AT008"} {
		if !has(findings, id) {
			t.Fatalf("missing %s in %+v", id, ids(findings))
		}
	}
}

func TestEvaluateMismatchAndOrphan(t *testing.T) {
	t.Parallel()

	github := graph.GitHubInventory{
		Repository: graph.Repository{
			Owner: "example-org", Name: "payments-api",
			SubClaimPrefix: "repo:example-org@1001/payments-api@2002",
			SubjectKnown:   true, UseImmutableSubject: true,
		},
	}
	role := graph.CloudRole{
		ARN: graph.StringField{Value: "arn:aws:iam::123456789012:role/orphan"},
		Trust: graph.TrustPolicy{Statements: []graph.TrustStatement{{
			Effect:     "Allow",
			Principals: graph.Principal{Federated: []string{"token.actions.githubusercontent.com"}},
			Actions:    []string{"sts:AssumeRoleWithWebIdentity"},
			Conditions: []graph.Condition{
				{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:aud", Values: []string{"sts.amazonaws.com"}},
				{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:sub", Values: []string{"repo:example-org/payments-api:environment:prod"}},
			},
		}}},
	}
	findings := Evaluate(github, graph.Inventory{Roles: []graph.CloudRole{role}}, []graph.RoleMatch{{
		RoleARN: role.ARN.Value,
		Result:  graph.MatchDeny,
	}})
	if !has(findings, "AT004") && !has(findings, "AT005") {
		t.Fatalf("expected mismatch finding, got %+v", ids(findings))
	}
	if !has(findings, "AT009") {
		t.Fatalf("expected orphan finding, got %+v", ids(findings))
	}
}

func TestEvaluateUnknownAndNegated(t *testing.T) {
	t.Parallel()

	role := graph.CloudRole{
		ARN: graph.StringField{Value: "arn:aws:iam::123456789012:role/payments-deploy"},
		Trust: graph.TrustPolicy{Statements: []graph.TrustStatement{{
			Effect:     "Allow",
			Principals: graph.Principal{Federated: []string{"token.actions.githubusercontent.com"}},
			NotActions: []string{"sts:TagSession"},
			Actions:    []string{"sts:AssumeRoleWithWebIdentity"},
			Conditions: []graph.Condition{
				{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:aud", Values: []string{"sts.amazonaws.com"}},
				{Operator: "StringNotEquals", Key: "token.actions.githubusercontent.com:sub", Values: []string{"repo:other/repo:ref:refs/heads/main"}},
			},
		}}},
	}
	findings := Evaluate(graph.GitHubInventory{}, graph.Inventory{Roles: []graph.CloudRole{role}}, []graph.RoleMatch{{
		RoleARN: role.ARN.Value,
		Result:  graph.MatchUnknown,
		Reason:  "unsupported",
		Claim:   graph.ClaimSet{WorkflowPath: "x.yml", JobID: "deploy"},
	}})
	if !has(findings, "AT014") || !has(findings, "AT010") {
		t.Fatalf("got %+v", ids(findings))
	}
}

func TestEvaluateMissingEnvironmentIsUnknown(t *testing.T) {
	t.Parallel()

	github := graph.GitHubInventory{
		Repository: graph.Repository{
			Owner: "example-org", Name: "payments-api",
			SubClaimPrefix: "repo:example-org/payments-api", SubjectKnown: true,
		},
		Missing: []string{"environments"},
	}
	findings := Evaluate(github, graph.Inventory{}, []graph.RoleMatch{{
		RoleARN: "arn:aws:iam::123456789012:role/payments-deploy",
		Result:  graph.MatchAllow,
		Claim: graph.ClaimSet{
			WorkflowPath: "deploy.yml",
			JobID:        "deploy",
			Event:        "push",
			Sub:          "repo:example-org/payments-api:environment:prod",
			Environment:  "prod",
		},
	}})
	if !has(findings, "AT010") {
		t.Fatalf("missing AT010 in %+v", ids(findings))
	}
	if has(findings, "AT006") || has(findings, "AT013") {
		t.Fatalf("missing evidence became a confirmed finding: %+v", ids(findings))
	}
}

func TestEvaluateAbsentEnvironmentIsAutoCreated(t *testing.T) {
	t.Parallel()

	github := graph.GitHubInventory{
		Repository: graph.Repository{
			Owner: "example-org", Name: "payments-api",
			SubClaimPrefix: "repo:example-org/payments-api", SubjectKnown: true,
		},
		Environments: []graph.Environment{},
	}
	findings := Evaluate(github, graph.Inventory{}, []graph.RoleMatch{{
		RoleARN: "arn:aws:iam::123456789012:role/payments-deploy",
		Result:  graph.MatchAllow,
		Claim: graph.ClaimSet{
			WorkflowPath: "deploy.yml",
			JobID:        "deploy",
			Event:        "push",
			Sub:          "repo:example-org/payments-api:environment:prod",
			Environment:  "prod",
		},
	}})
	if !has(findings, "AT013") || !has(findings, "AT006") {
		t.Fatalf("got %+v", ids(findings))
	}
}

func TestEvaluateUnknownAdminBypass(t *testing.T) {
	t.Parallel()

	github := graph.GitHubInventory{
		Environments: []graph.Environment{{
			Name: "prod", Collected: true, RequiredReviewers: true, PreventSelfReview: true,
		}},
	}
	findings := Evaluate(github, graph.Inventory{}, []graph.RoleMatch{{
		RoleARN: "arn:aws:iam::123456789012:role/payments-deploy",
		Result:  graph.MatchAllow,
		Claim: graph.ClaimSet{
			WorkflowPath: "deploy.yml",
			JobID:        "deploy",
			Environment:  "prod",
			Sub:          "repo:example-org/payments-api:environment:prod",
		},
	}})
	if !has(findings, "AT010") {
		t.Fatalf("missing AT010 in %+v", ids(findings))
	}
	if has(findings, "AT006") {
		t.Fatalf("unknown bypass became AT006: %+v", ids(findings))
	}
}

func TestEvaluateRefAndDefaultBranch(t *testing.T) {
	t.Parallel()

	github := graph.GitHubInventory{
		Repository: graph.Repository{
			Owner: "example-org", Name: "payments-api",
			SubClaimPrefix: "repo:example-org/payments-api", SubjectKnown: true,
		},
		Missing: []string{"rulesets"},
	}
	findings := Evaluate(github, graph.Inventory{}, []graph.RoleMatch{{
		RoleARN: "arn:aws:iam::123456789012:role/payments-deploy",
		Result:  graph.MatchAllow,
		Claim: graph.ClaimSet{
			WorkflowPath: "notify.yml",
			JobID:        "notify",
			Event:        "workflow_run",
			Sub:          "repo:example-org/payments-api:ref:refs/heads/main",
			Ref:          "refs/heads/main",
		},
	}})
	if !has(findings, "AT007") || !has(findings, "AT011") || !has(findings, "AT012") {
		t.Fatalf("got %+v", ids(findings))
	}
}

func has(findings []Finding, id string) bool {
	for _, finding := range findings {
		if finding.RuleID == id {
			return true
		}
	}
	return false
}

func ids(findings []Finding) []string {
	var out []string
	for _, finding := range findings {
		out = append(out, finding.RuleID)
	}
	return out
}
