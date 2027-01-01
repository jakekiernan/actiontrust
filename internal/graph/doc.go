// Package graph holds the workflow-to-role correlation model:
//
//	workflow -> job -> OIDC claims -> cloud role -> permissions
//
// Unsupported IAM conditions produce MatchUnknown rather than a guessed
// allow or deny. Claim enumeration and trust matching are not implemented yet.
package graph

// Graph is a placeholder for the workflow-to-role correlation graph.
type Graph struct{}
