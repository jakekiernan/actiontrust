// Package collect gathers the inputs actiontrust needs to correlate GitHub
// Actions OIDC identity with cloud IAM trust.
//
// Planned collectors, not implemented in milestone 0:
//
//   - Terraform plan JSON for aws_iam_role trust policies and attached or
//     inline permission policies.
//   - Optional read-only live AWS IAM inventory.
//   - GitHub workflows, environments, rulesets, branch protections, and OIDC
//     subject-claim settings from the GitHub API or a local checkout.
//
// Collectors emit typed snapshots. They do not evaluate trust or emit findings.
// Missing or unauthorized inputs stay explicit so later stages can mark
// affected matches as unknown instead of guessing.
package collect

// Snapshot is a placeholder for the collected GitHub and cloud inventory.
// The concrete graph input types are defined with the collectors.
type Snapshot struct{}
