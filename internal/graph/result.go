package graph

// MatchResult is the outcome of evaluating one predicted claim set against
// one cloud role trust policy.
type MatchResult string

const (
	// MatchAllow means every evaluated condition was understood and satisfied,
	// and no understood deny applied.
	MatchAllow MatchResult = "allow"
	// MatchDeny means an understood allow condition failed, or an understood
	// deny applied.
	MatchDeny MatchResult = "deny"
	// MatchUnknown means a condition, claim, or required fact could not be
	// evaluated, and no understood deny already decided the result.
	MatchUnknown MatchResult = "unknown"
)

// Valid reports whether r is one of the defined match results.
func (r MatchResult) Valid() bool {
	switch r {
	case MatchAllow, MatchDeny, MatchUnknown:
		return true
	default:
		return false
	}
}

// SubjectFormat identifies how GitHub assembled the OIDC subject.
type SubjectFormat string

const (
	// SubjectLegacy is the name-based subject, repo:OWNER/REPO:....
	SubjectLegacy SubjectFormat = "legacy"
	// SubjectImmutable includes owner and repository IDs.
	SubjectImmutable SubjectFormat = "immutable"
	// SubjectCustom is a customized include_claim_keys template.
	SubjectCustom SubjectFormat = "custom"
	// SubjectUnknown means the collector could not determine the format.
	SubjectUnknown SubjectFormat = "unknown"
)

// Valid reports whether f is one of the defined subject formats.
func (f SubjectFormat) Valid() bool {
	switch f {
	case SubjectLegacy, SubjectImmutable, SubjectCustom, SubjectUnknown:
		return true
	default:
		return false
	}
}
