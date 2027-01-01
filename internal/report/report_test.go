package report

import "testing"

func TestDocumentZeroValue(t *testing.T) {
	t.Parallel()

	var d Document
	if d.Findings != nil {
		t.Fatal("expected nil findings on zero Document")
	}

	d.Findings = []Finding{{RuleID: "AT010", Severity: "info", Match: "unknown"}}
	if len(d.Findings) != 1 || d.Findings[0].Match != "unknown" {
		t.Fatalf("unexpected document: %+v", d)
	}
}
