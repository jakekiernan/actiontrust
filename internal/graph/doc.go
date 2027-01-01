// Package graph holds the workflow-to-role correlation model:
//
//	workflow -> job -> OIDC claims -> cloud role -> permissions
//
// Unsupported IAM conditions produce MatchUnknown rather than a guessed
// allow or deny.
package graph
