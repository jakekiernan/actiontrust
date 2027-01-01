package scan

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

func TestProposedFixKeepsDeployAndDropsWildcard(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..", "testdata", "fixtures")
	result, err := Run(Options{
		PlanPath:  filepath.Join(root, "terraform", "plan-json", "vulnerable-legacy-wildcard.json"),
		GitHubDir: filepath.Join(root, "scenarios", "weak-environment-admin-role", "github"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Fixes) == 0 {
		t.Fatal("expected a proposed fix")
	}
	if !strings.Contains(result.Fixes[0].Diff, "repo:example-org/payments-api:environment:prod") {
		t.Fatalf("diff = %s", result.Fixes[0].Diff)
	}

	role := result.Snapshot.AWS.Roles[0]
	role.Trust.Statements[0].Conditions = []graph.Condition{
		{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:sub", Values: []string{"repo:example-org/payments-api:environment:prod"}},
		{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:aud", Values: []string{"sts.amazonaws.com"}},
		{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:repository_id", Values: []string{"2002"}},
		{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:repository_owner_id", Values: []string{"1001"}},
	}
	providers := result.Snapshot.AWS.Providers
	deploy := graph.MatchTrust(role, graph.ClaimSet{
		Sub:               "repo:example-org/payments-api:environment:prod",
		Aud:               "sts.amazonaws.com",
		RepositoryID:      "2002",
		RepositoryOwnerID: "1001",
		Environment:       "prod",
	}, providers)
	if deploy.Result != graph.MatchAllow {
		t.Fatalf("deploy path = %+v", deploy)
	}
	attack := graph.MatchTrust(role, graph.ClaimSet{
		Sub:               "repo:example-org/payments-api:pull_request",
		Aud:               "sts.amazonaws.com",
		RepositoryID:      "2002",
		RepositoryOwnerID: "1001",
	}, providers)
	if attack.Result != graph.MatchDeny {
		t.Fatalf("attack path = %+v", attack)
	}
}
