// Package rules evaluates the correlation graph and emits findings.
//
// Each rule has a stable ID, severity, description, and a fix hint. Planned
// MVP rules cover wildcard or missing sub/aud conditions, trust in deleted or
// renamed repositories, environment trust without required reviewers or
// protections, untrusted triggers that can reach jobs with id-token: write,
// orphaned roles, legacy versus immutable subject mismatches, default-branch
// events that can mint a branch subject, and auto-created environments.
// Unsupported conditions stay unknown.
//
// Rules are implemented in Go for the MVP. See docs/design.md for the CEL
// tradeoff. Milestone 0 defines the package boundary and finding contract only.
package rules

// Severity is the rule severity before permission ranking.
type Severity string

const (
	// SeverityHigh is a confirmed path to privileged or broadly assumable trust.
	SeverityHigh Severity = "high"
	// SeverityMedium is a real weakness with a narrower blast radius or an
	// availability break that invites a wider policy.
	SeverityMedium Severity = "medium"
	// SeverityLow is hygiene, such as an orphaned role.
	SeverityLow Severity = "low"
	// SeverityInfo is an unknown or advisory result.
	SeverityInfo Severity = "info"
)

// Valid reports whether s is one of the defined severities.
func (s Severity) Valid() bool {
	switch s {
	case SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	default:
		return false
	}
}

// Finding is a single rule result. Match is the graph match that justified it.
type Finding struct {
	// RuleID is the stable identifier, for example AT001.
	RuleID string
	// Severity is the rule's default severity before permission ranking.
	Severity Severity
	// Match is allow, deny, or unknown for the cited path.
	Match string
}
