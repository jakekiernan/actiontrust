// Package collect gathers the inputs actiontrust needs to correlate GitHub
// Actions OIDC identity with cloud IAM trust.
//
// Implemented in this milestone:
//
//   - Terraform plan JSON for aws_iam_role trust policies, attached and inline
//     permission policies, and aws_iam_openid_connect_provider resources.
//     Role attachments accept a role name or a role ARN, including ARNs with
//     a path. Managed policies missing from the plan stay unknown, except a
//     small well-known AWS managed policy table that records privilege class
//     for offline ranking. Plan JSON is capped at DefaultMaxPlanBytes unless
//     WithMaxPlanBytes sets another limit.
//
// Planned, not implemented yet:
//
//   - Optional read-only live AWS IAM inventory.
//   - GitHub workflows, environments, rulesets, branch protections, and OIDC
//     subject-claim settings from the GitHub API or a local checkout.
//
// Collectors emit typed snapshots. They do not evaluate trust or emit findings.
// Computed or missing inputs stay explicit so later stages can mark affected
// matches as unknown instead of guessing.
package collect

import "github.com/jakekiernan/actiontrust/internal/graph"

// Snapshot is the collected inventory. GitHub fields stay empty until that
// collector lands.
type Snapshot struct {
	AWS graph.Inventory `json:"aws"`
}
