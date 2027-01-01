package graph

import "testing"

func TestMatchResultValid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value MatchResult
		want  bool
	}{
		{name: "allow", value: MatchAllow, want: true},
		{name: "deny", value: MatchDeny, want: true},
		{name: "unknown", value: MatchUnknown, want: true},
		{name: "empty", value: "", want: false},
		{name: "guess", value: "maybe", want: false},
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

func TestSubjectFormatValid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value SubjectFormat
		want  bool
	}{
		{name: "legacy", value: SubjectLegacy, want: true},
		{name: "immutable", value: SubjectImmutable, want: true},
		{name: "custom", value: SubjectCustom, want: true},
		{name: "unknown", value: SubjectUnknown, want: true},
		{name: "empty", value: "", want: false},
		{name: "other", value: "ghes", want: false},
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
