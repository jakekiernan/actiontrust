package rules

import "testing"

func TestFindingFields(t *testing.T) {
	t.Parallel()

	f := Finding{RuleID: "AT000", Severity: "info"}
	if f.RuleID != "AT000" || f.Severity != "info" {
		t.Fatalf("unexpected finding: %+v", f)
	}
}
