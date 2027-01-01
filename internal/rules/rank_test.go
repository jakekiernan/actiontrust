package rules

import (
	"testing"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

func TestRankAdminWriteRead(t *testing.T) {
	t.Parallel()

	admin := graph.CloudRole{Permissions: graph.PermissionSet{
		Inline: []graph.InlinePolicy{{Document: graph.PolicyDocument{Statements: []graph.PermissionStatement{{
			Effect: "Allow", Actions: []string{"*"}, Resources: []string{"*"},
		}}}}},
	}}
	if Rank(admin) != graph.PrivilegeAdmin {
		t.Fatalf("admin = %s", Rank(admin))
	}
	write := graph.CloudRole{Permissions: graph.PermissionSet{
		Managed: []graph.ManagedPolicy{{Document: graph.PolicyDocument{Statements: []graph.PermissionStatement{{
			Effect: "Allow", Actions: []string{"s3:PutObject"}, Resources: []string{"arn:aws:s3:::example-payments-artifacts/*"},
		}}}}},
	}}
	if Rank(write) != graph.PrivilegeWrite {
		t.Fatalf("write = %s", Rank(write))
	}
	read := graph.CloudRole{Permissions: graph.PermissionSet{
		Managed: []graph.ManagedPolicy{{Document: graph.PolicyDocument{
			Unknown: true, PrivilegeClass: graph.PrivilegeRead,
		}}},
	}}
	if Rank(read) != graph.PrivilegeRead {
		t.Fatalf("read = %s", Rank(read))
	}
}

func TestRankUnknownWhenNoPoliciesCollected(t *testing.T) {
	t.Parallel()

	if got := Rank(graph.CloudRole{}); got != "" {
		t.Fatalf("rank = %q, want unknown", got)
	}
}
