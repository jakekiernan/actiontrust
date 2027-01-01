// Package report renders findings for humans and machines.
//
// Planned outputs, not implemented in milestone 0:
//
//   - Human-readable CLI text.
//   - JSON for automation.
//   - SARIF for GitHub code scanning.
//
// Reports include ranked severity, the graph path that justified the finding,
// unknown-match explanations, and generated Terraform diffs when a safe
// tightening exists. Unknown results stay visible and are not rewritten as
// allow or deny.
package report

// Document is a complete scan report.
type Document struct {
	// Findings is the ordered result set after permission ranking.
	Findings []Finding
}

// Finding is a reported result. The rules package owns evaluation; report
// owns presentation.
type Finding struct {
	RuleID   string
	Severity string
	Match    string
}
