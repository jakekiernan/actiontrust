// Package rules evaluates the correlation graph and emits findings.
//
// Each rule has a stable ID, severity, description, and a fix hint. Planned
// MVP rules cover wildcard or missing sub/aud conditions, trust in deleted or
// renamed repositories, environment trust without required reviewers or
// protections, untrusted triggers that can reach jobs with id-token: write,
// orphaned roles, and legacy versus immutable subject mismatches.
// Unsupported conditions stay unknown.
//
// Rules are implemented in Go for the MVP. See docs/design.md for the CEL
// tradeoff. Milestone 0 defines the package boundary only.
package rules

// Finding is a placeholder for a single rule result.
type Finding struct {
	// RuleID is the stable identifier, for example AT001.
	RuleID string
	// Severity is the rule's default severity before permission ranking.
	Severity string
}
