package collect

import (
	"strings"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

// wellKnownManagedPolicy is one AWS-managed policy the parser can rank
// without a policy document in the Terraform plan.
type wellKnownManagedPolicy struct {
	Name  string
	Class graph.PrivilegeClass
}

// wellKnownManagedPolicies is a deliberately small table of AWS managed
// policy ARNs. Keys are the commercial-partition ARNs. Lookup also accepts
// the same policy path in other partitions.
//
// Limits:
//   - AWS can change a managed policy document. The class is a ranking hint,
//     not a substitute for the current policy JSON.
//   - The table does not include every AWS managed policy. Unlisted ARNs stay
//     unknown until live AWS collection resolves the document.
//   - A customer-managed policy that reuses one of these names is not treated
//     as well-known unless its ARN is an AWS managed policy ARN.
//   - Full statements are not invented. Live AWS collection can still fetch
//     the document later.
var wellKnownManagedPolicies = map[string]wellKnownManagedPolicy{
	"arn:aws:iam::aws:policy/AdministratorAccess": {Name: "AdministratorAccess", Class: graph.PrivilegeAdmin},
	"arn:aws:iam::aws:policy/PowerUserAccess":     {Name: "PowerUserAccess", Class: graph.PrivilegeWrite},
	"arn:aws:iam::aws:policy/IAMFullAccess":       {Name: "IAMFullAccess", Class: graph.PrivilegeAdmin},
	"arn:aws:iam::aws:policy/ReadOnlyAccess":      {Name: "ReadOnlyAccess", Class: graph.PrivilegeRead},
}

func lookupWellKnownManagedPolicy(arn string) (wellKnownManagedPolicy, bool) {
	if known, ok := wellKnownManagedPolicies[arn]; ok {
		return known, true
	}
	path, ok := awsManagedPolicyPath(arn)
	if !ok {
		return wellKnownManagedPolicy{}, false
	}
	known, found := wellKnownManagedPolicies["arn:aws:iam::aws:policy/"+path]
	return known, found
}

func awsManagedPolicyPath(arn string) (string, bool) {
	// arn:partition:iam::aws:policy/Name
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "iam" || parts[3] != "" || parts[4] != "aws" {
		return "", false
	}
	const prefix = "policy/"
	if !strings.HasPrefix(parts[5], prefix) {
		return "", false
	}
	path := strings.TrimPrefix(parts[5], prefix)
	if path == "" {
		return "", false
	}
	return path, true
}
