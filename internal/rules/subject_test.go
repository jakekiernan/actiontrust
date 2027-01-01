package rules

import (
	"testing"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

func TestInspectSubject(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "legacy exact", value: "repo:example-org/payments-api:environment:prod"},
		{name: "immutable exact", value: "repo:example-org@1001/payments-api@2002:environment:prod"},
		{name: "encoded colon", value: "repo:example-org/payments-api:environment:prod%3Ablue"},
		{name: "legacy hyphen id", value: "repo:example-org-1001/payments-api-2002:environment:prod", want: true},
		{name: "colon id delimiter", value: "repo:example-org:1001/payments-api:2002:environment:prod", want: true},
		{name: "unencoded colon", value: "repo:example-org/payments-api:environment:prod:blue", want: true},
		{name: "owner wildcard", value: "repo:example-org*", want: true},
		{name: "immutable org wildcard", value: "repo:example-org@1001/*", want: true},
		{name: "mixed delimiters", value: "repo:example-org@1001/payments-api:environment:prod", want: true},
		{name: "legacy prefix", value: "repo:example-org/payments-api"},
		{name: "immutable prefix", value: "repo:example-org@1001/payments-api@2002"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := inspectSubject(tt.value) != ""
			if got != tt.want {
				t.Fatalf("inspectSubject(%q) = %q, want finding %v", tt.value, inspectSubject(tt.value), tt.want)
			}
		})
	}
}

func TestEvaluateHyphenSubject(t *testing.T) {
	t.Parallel()

	github := graph.GitHubInventory{Repository: graph.Repository{
		Owner: "example-org-1001", Name: "payments-api-2002",
		SubClaimPrefix: "repo:example-org-1001/payments-api-2002", SubjectKnown: true,
	}}
	role := graph.CloudRole{
		ARN: graph.StringField{Value: "arn:aws:iam::123456789012:role/payments-deploy"},
		Trust: graph.TrustPolicy{Statements: []graph.TrustStatement{{
			Effect:     "Allow",
			Principals: graph.Principal{Federated: []string{"token.actions.githubusercontent.com"}},
			Actions:    []string{"sts:AssumeRoleWithWebIdentity"},
			Conditions: []graph.Condition{
				{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:aud", Values: []string{"sts.amazonaws.com"}},
				{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:sub", Values: []string{"repo:example-org-1001/payments-api-2002:environment:prod"}},
			},
		}}},
	}
	findings := Evaluate(github, graph.Inventory{Roles: []graph.CloudRole{role}}, nil)
	if !has(findings, "AT015") {
		t.Fatalf("missing AT015 in %+v", ids(findings))
	}
}

func TestEvaluateSafeImmutableSubject(t *testing.T) {
	t.Parallel()

	github := graph.GitHubInventory{Repository: graph.Repository{
		Owner: "example-org", Name: "payments-api",
		SubClaimPrefix: "repo:example-org@1001/payments-api@2002",
		SubjectKnown:   true, UseImmutableSubject: true, UseDefaultSubject: true,
	}}
	role := graph.CloudRole{
		ARN: graph.StringField{Value: "arn:aws:iam::123456789012:role/payments-deploy"},
		Trust: graph.TrustPolicy{Statements: []graph.TrustStatement{{
			Effect:     "Allow",
			Principals: graph.Principal{Federated: []string{"token.actions.githubusercontent.com"}},
			Actions:    []string{"sts:AssumeRoleWithWebIdentity"},
			Conditions: []graph.Condition{
				{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:aud", Values: []string{"sts.amazonaws.com"}},
				{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:sub", Values: []string{"repo:example-org@1001/payments-api@2002:environment:prod"}},
			},
		}}},
	}
	findings := Evaluate(github, graph.Inventory{Roles: []graph.CloudRole{role}}, nil)
	if has(findings, "AT015") {
		t.Fatalf("unexpected AT015 in %+v", ids(findings))
	}
}

func TestEvaluateCustomSubjectOmitsRepo(t *testing.T) {
	t.Parallel()

	github := graph.GitHubInventory{Repository: graph.Repository{
		Owner: "example-org", Name: "payments-api",
		SubClaimPrefix: "repo:example-org/payments-api", SubjectKnown: true,
		UseDefaultSubject: false, IncludeClaimKeys: []string{"environment"},
	}}
	findings := Evaluate(github, graph.Inventory{}, nil)
	if !has(findings, "AT015") {
		t.Fatalf("missing AT015 in %+v", ids(findings))
	}
}
