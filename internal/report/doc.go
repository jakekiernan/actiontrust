// Package report renders findings as CLI text, JSON, and SARIF.
// Unknown results stay visible.
package report

// Document is a complete scan report.
type Document struct {
	Findings []Finding
}

// Finding is a reported result. Evaluation lives in rules.
type Finding struct {
	RuleID   string
	Severity string
	Match    string
}
