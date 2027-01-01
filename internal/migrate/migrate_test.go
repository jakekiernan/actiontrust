package migrate

import (
	"strings"
	"testing"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

func TestSubjectsDualAccept(t *testing.T) {
	t.Parallel()

	plan, err := Subjects(graph.Repository{
		Owner: "example-org", Name: "payments-api", ID: 2002, OwnerID: 1001,
		SubClaimPrefix: "repo:example-org/payments-api", SubjectKnown: true,
	}, graph.Inventory{Roles: []graph.CloudRole{{
		ARN: graph.StringField{Value: "arn:aws:iam::123456789012:role/payments-deploy"},
		Trust: graph.TrustPolicy{Statements: []graph.TrustStatement{{
			Conditions: []graph.Condition{{
				Key:    "token.actions.githubusercontent.com:sub",
				Values: []string{"repo:example-org/payments-api:environment:prod"},
			}},
		}}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Fixes) != 1 {
		t.Fatalf("fixes = %+v", plan.Fixes)
	}
	if !strings.Contains(plan.Fixes[0].Diff, "repo:example-org@1001/payments-api@2002:environment:prod") {
		t.Fatalf("diff = %s", plan.Fixes[0].Diff)
	}
}
