package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestScanScenarios(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		scenario string
		plan     string
		wantRule string
		forbid   string
	}{
		{
			name:     "weak environment admin",
			scenario: "weak-environment-admin-role",
			plan:     "vulnerable-legacy-wildcard.json",
			wantRule: "AT006",
		},
		{
			name:     "well scoped immutable",
			scenario: "well-scoped-immutable",
			plan:     "well-scoped-immutable.json",
			forbid:   "AT006",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := filepath.Join("..", "..", "testdata", "fixtures")
			result, err := Run(Options{
				PlanPath:  filepath.Join(root, "terraform", "plan-json", tt.plan),
				GitHubDir: filepath.Join(root, "scenarios", tt.scenario, "github"),
			})
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantRule != "" && !hasRule(result, tt.wantRule) {
				t.Fatalf("missing %s in %+v", tt.wantRule, ruleIDs(result))
			}
			if tt.forbid != "" && hasRule(result, tt.forbid) {
				t.Fatalf("unexpected %s in %+v", tt.forbid, ruleIDs(result))
			}

			got, err := json.MarshalIndent(ruleIDs(result), "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, '\n')
			golden := filepath.Join("testdata", tt.scenario+".golden.json")
			if os.Getenv("UPDATE_GOLDEN") == "1" {
				if err = os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(golden, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Fatalf("golden mismatch\n got: %s\nwant: %s", got, want)
			}
		})
	}
}

func hasRule(result Result, id string) bool {
	for _, finding := range result.Findings {
		if finding.RuleID == id {
			return true
		}
	}
	return false
}

func ruleIDs(result Result) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, finding := range result.Findings {
		if seen[finding.RuleID] {
			continue
		}
		seen[finding.RuleID] = true
		out = append(out, finding.RuleID)
	}
	return out
}
