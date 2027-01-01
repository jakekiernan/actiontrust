package graph

import "testing"

func TestCorrelateAndRefClaims(t *testing.T) {
	t.Parallel()

	github := GitHubInventory{
		Repository: Repository{
			Owner: "example-org", Name: "payments-api", DefaultBranch: "main",
			SubClaimPrefix: "repo:example-org/payments-api", SubjectKnown: true,
			UseDefaultSubject: true, PermissionsKnown: true, ForkWriteTokensKnown: true,
		},
		Workflows: []Workflow{{
			Path:        "notify.yml",
			Name:        "notify",
			Triggers:    []Trigger{{Event: "workflow_run"}},
			Permissions: Permissions{Set: true, Scopes: map[string]string{"id-token": "write"}},
			Jobs:        []Job{{ID: "notify", Audience: "sts.amazonaws.com", AudienceKnown: true}},
		}},
	}
	aws := Inventory{
		Roles: []CloudRole{{
			ARN: StringField{Value: "arn:aws:iam::123456789012:role/payments-deploy"},
			Trust: TrustPolicy{Statements: []TrustStatement{{
				Effect:     "Allow",
				Principals: Principal{Federated: []string{"token.actions.githubusercontent.com"}},
				Actions:    []string{"sts:AssumeRoleWithWebIdentity"},
				Conditions: []Condition{
					{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:aud", Values: []string{"sts.amazonaws.com"}},
					{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:sub", Values: []string{"repo:example-org/payments-api:ref:refs/heads/main"}},
				},
			}}},
		}},
		Providers: []OIDCProvider{{
			ClientIDs: StringListField{Values: []string{"sts.amazonaws.com"}},
		}},
	}
	matches := Correlate(github, aws)
	if len(matches) != 1 || matches[0].Result != MatchAllow {
		t.Fatalf("matches = %+v", matches)
	}
	if matches[0].Claim.Sub != "repo:example-org/payments-api:ref:refs/heads/main" {
		t.Fatalf("sub = %q", matches[0].Claim.Sub)
	}
}
