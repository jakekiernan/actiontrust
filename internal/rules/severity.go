package rules

// Severity is the rule severity before permission ranking.
type Severity string

const (
	// SeverityHigh is a confirmed path to privileged or broadly assumable trust.
	SeverityHigh Severity = "high"
	// SeverityMedium is a real weakness with a narrower blast radius, or an
	// availability break that invites a wider policy.
	SeverityMedium Severity = "medium"
	// SeverityLow is hygiene, such as an orphaned role.
	SeverityLow Severity = "low"
	// SeverityInfo is an unknown or advisory result.
	SeverityInfo Severity = "info"
)

// Valid reports whether s is a defined severity.
func (s Severity) Valid() bool {
	switch s {
	case SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	default:
		return false
	}
}
