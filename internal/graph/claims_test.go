package graph

import "testing"

func TestEnumerateClaimsEnvironmentAndUnknownTarget(t *testing.T) {
	t.Parallel()

	inv := GitHubInventory{
		Repository: Repository{
			Owner:                      "example-org",
			Name:                       "payments-api",
			ID:                         2002,
			OwnerID:                    1001,
			DefaultBranch:              "main",
			SubClaimPrefix:             "repo:example-org@1001/payments-api@2002",
			UseImmutableSubject:        true,
			UseDefaultSubject:          true,
			SubjectKnown:               true,
			PermissionsKnown:           true,
			DefaultWorkflowPermissions: "read",
			ForkWriteTokensKnown:       true,
		},
		Workflows: []Workflow{{
			Path:        "release.yml",
			Triggers:    []Trigger{{Event: "pull_request_target"}},
			Permissions: Permissions{Set: true, Scopes: map[string]string{"id-token": "write"}},
			Jobs: []Job{
				{ID: "deploy", Environment: "prod", Audience: "sts.amazonaws.com", AudienceKnown: true},
				{ID: "notify", Audience: "sts.amazonaws.com", AudienceKnown: true},
			},
		}},
	}
	claims := EnumerateClaims(inv)
	if len(claims) != 2 {
		t.Fatalf("claims = %+v", claims)
	}
	var deploy, notify ClaimSet
	for _, claim := range claims {
		switch claim.JobID {
		case "deploy":
			deploy = claim
		case "notify":
			notify = claim
		}
	}
	if deploy.Sub != "repo:example-org@1001/payments-api@2002:environment:prod" {
		t.Fatalf("deploy sub = %q", deploy.Sub)
	}
	if !notify.SubUnknown {
		t.Fatalf("notify should have unknown pull_request_target subject: %+v", notify)
	}
}

func TestCustomSubjectAndLegacyPullRequest(t *testing.T) {
	t.Parallel()

	inv := GitHubInventory{
		Repository: Repository{
			Owner: "example-org", Name: "payments-api", DefaultBranch: "main",
			SubClaimPrefix: "repo:example-org/payments-api", SubjectKnown: true,
			UseDefaultSubject: false, IncludeClaimKeys: []string{"environment"},
			PermissionsKnown: true, ForkWriteTokensKnown: true,
		},
		Workflows: []Workflow{{
			Path:     "deploy.yml",
			Triggers: []Trigger{{Event: "push", Branches: []string{"main"}}},
			Jobs: []Job{{
				ID: "deploy", Environment: "prod",
				Permissions:   Permissions{Set: true, Scopes: map[string]string{"id-token": "write"}},
				AudienceKnown: true, Audience: "sts.amazonaws.com",
			}},
		}},
	}
	claims := EnumerateClaims(inv)
	if len(claims) != 1 || claims[0].Format != SubjectCustom {
		t.Fatalf("claims = %+v", claims)
	}

	inv.Repository.UseDefaultSubject = true
	inv.Repository.IncludeClaimKeys = nil
	inv.Workflows[0].Triggers = []Trigger{{Event: "pull_request"}}
	inv.Workflows[0].Jobs[0].Environment = ""
	claims = EnumerateClaims(inv)
	if len(claims) != 1 || claims[0].Sub != "repo:example-org/payments-api:pull_request" {
		t.Fatalf("pull_request claims = %+v", claims)
	}
}

func TestJobLevelPermissionsReplaceWorkflow(t *testing.T) {
	t.Parallel()

	inv := GitHubInventory{
		Repository: Repository{
			Owner: "example-org", Name: "payments-api", DefaultBranch: "main",
			SubClaimPrefix: "repo:example-org/payments-api", SubjectKnown: true,
			UseDefaultSubject: true, PermissionsKnown: true, ForkWriteTokensKnown: true,
		},
		Workflows: []Workflow{{
			Path:        "ci.yml",
			Triggers:    []Trigger{{Event: "push", Branches: []string{"main"}}},
			Permissions: Permissions{Set: true, Scopes: map[string]string{"id-token": "write"}},
			Jobs: []Job{{
				ID:            "test",
				Permissions:   Permissions{Set: true, Scopes: map[string]string{"contents": "read"}},
				AudienceKnown: true,
				Audience:      "https://github.com/example-org",
			}},
		}},
	}
	if claims := EnumerateClaims(inv); len(claims) != 0 {
		t.Fatalf("job permissions should replace workflow grant: %+v", claims)
	}
}
