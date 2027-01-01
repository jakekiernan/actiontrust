// Package graph builds the correlation graph that actiontrust evaluates.
//
// The intended path is:
//
//	workflow -> job -> possible OIDC token claims -> matching cloud role -> permissions
//
// Graph construction owns claim-set enumeration and trust-policy matching,
// including GitHub's legacy name-based subject format and the immutable
// subject format that includes owner and repository IDs. Unsupported IAM
// conditions produce an unknown match rather than an allow or deny guess.
//
// Milestone 0 defines the package boundary only.
package graph

// Graph is a placeholder for the workflow-to-role correlation graph.
type Graph struct{}
