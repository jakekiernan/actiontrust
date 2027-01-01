package collect

import (
	"strings"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

type wellKnownManagedPolicy struct {
	Name  string
	Class graph.PrivilegeClass
}

// AWS can revise these documents. The class is a ranking hint for offline
// scans, not the live policy JSON. Unlisted ARNs, and customer policies that
// reuse these names, stay unknown until the document is in the plan or live
// AWS collection fetches it.
var wellKnownManagedPolicies = map[string]wellKnownManagedPolicy{
	"arn:aws:iam::aws:policy/AdministratorAccess": {Name: "AdministratorAccess", Class: graph.PrivilegeAdmin},
	"arn:aws:iam::aws:policy/PowerUserAccess":     {Name: "PowerUserAccess", Class: graph.PrivilegeWrite},
	"arn:aws:iam::aws:policy/IAMFullAccess":       {Name: "IAMFullAccess", Class: graph.PrivilegeAdmin},
	"arn:aws:iam::aws:policy/ReadOnlyAccess":      {Name: "ReadOnlyAccess", Class: graph.PrivilegeRead},
}

func lookupWellKnownManagedPolicy(arn string) (wellKnownManagedPolicy, bool) {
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
