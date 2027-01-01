package rules

import "testing"

func TestSeverityValid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value Severity
		want  bool
	}{
		{name: "high", value: SeverityHigh, want: true},
		{name: "medium", value: SeverityMedium, want: true},
		{name: "low", value: SeverityLow, want: true},
		{name: "info", value: SeverityInfo, want: true},
		{name: "empty", value: "", want: false},
		{name: "critical", value: "critical", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.value.Valid(); got != tt.want {
				t.Fatalf("Valid() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFindingFields(t *testing.T) {
	t.Parallel()

	f := Finding{RuleID: "AT001", Severity: SeverityHigh, Match: "allow"}
	if f.RuleID != "AT001" || !f.Severity.Valid() || f.Match != "allow" {
		t.Fatalf("unexpected finding: %+v", f)
	}
}
