package rules

import (
	"testing"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

func TestEvaluateGCPMissingCondition(t *testing.T) {
	t.Parallel()

	findings := EvaluateGCP(graph.GCPInventory{
		Providers: []graph.WIPProvider{{
			Address: "google_iam_workload_identity_pool_provider.github",
			Issuer:  graph.StringField{Value: "https://token.actions.githubusercontent.com"},
		}},
		Bindings: []graph.SABinding{{
			Address: "google_service_account_iam_member.wif",
			Role:    "roles/iam.workloadIdentityUser",
			Members: []string{"principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/github/*"},
		}},
	}, graph.GitHubInventory{Repository: graph.Repository{Owner: "example-org", Name: "payments-api"}})
	if len(findings) < 2 {
		t.Fatalf("findings = %+v", findings)
	}
}
