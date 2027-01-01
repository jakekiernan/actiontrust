package scan

import (
	"path/filepath"
	"testing"
)

func TestSubjectBoundaryFixtures(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..", "testdata", "fixtures")
	tests := []struct {
		name string
		want bool
	}{
		{name: "hyphen-legacy-vulnerable", want: true},
		{name: "hyphen-legacy-safe", want: false},
		{name: "hyphen-immutable-vulnerable", want: true},
		{name: "hyphen-immutable-safe", want: false},
		{name: "colon-legacy-vulnerable", want: true},
		{name: "colon-legacy-safe", want: false},
		{name: "colon-immutable-vulnerable", want: true},
		{name: "colon-immutable-safe", want: false},
		{name: "wildcard-legacy-vulnerable", want: true},
		{name: "wildcard-legacy-safe", want: false},
		{name: "wildcard-immutable-vulnerable", want: true},
		{name: "wildcard-immutable-safe", want: false},
		{name: "format-legacy-vulnerable", want: true},
		{name: "format-immutable-vulnerable", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result, err := Run(Options{
				PlanPath:  filepath.Join(root, "terraform", "plan-json", tt.name+".json"),
				GitHubDir: filepath.Join(root, "scenarios", tt.name, "github"),
			})
			if err != nil {
				t.Fatal(err)
			}
			got := hasRule(result, "AT015")
			if got != tt.want {
				t.Fatalf("AT015 = %v, want %v, rules = %v", got, tt.want, ruleIDs(result))
			}
		})
	}
}

func TestOrgBaselineDiff(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..", "testdata", "fixtures", "orgs", "example-org")
	result, err := Run(Options{
		PlanPath: filepath.Join(root, "plan.json"),
		OrgDir:   filepath.Join(root, "repos"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(result, "AT003") || !hasRule(result, "AT006") {
		t.Fatalf("org scan rules = %v", ruleIDs(result))
	}
}
