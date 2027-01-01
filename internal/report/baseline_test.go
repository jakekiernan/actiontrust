package report

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/jakekiernan/actiontrust/internal/graph"
	"github.com/jakekiernan/actiontrust/internal/rules"
)

func TestDiffBaselineNewAndWorsened(t *testing.T) {
	t.Parallel()

	base := Document{Findings: []rules.Finding{{
		RuleID: "AT003", Severity: rules.SeverityHigh, Match: graph.MatchAllow,
		Description: "broad sub", RoleARN: "arn:aws:iam::123456789012:role/beta",
		Repository: "example-org/beta-api", PermissionClass: graph.PrivilegeRead,
	}}}
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, base); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "baseline.sarif")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	idx, err := ReadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}

	current := []rules.Finding{
		{
			RuleID: "AT003", Severity: rules.SeverityHigh, Match: graph.MatchAllow,
			Description: "broad sub", RoleARN: "arn:aws:iam::123456789012:role/beta",
			Repository: "example-org/beta-api", PermissionClass: graph.PrivilegeRead,
		},
		{
			RuleID: "AT003", Severity: rules.SeverityHigh, Match: graph.MatchAllow,
			Description: "broad sub", RoleARN: "arn:aws:iam::123456789012:role/delta",
			Repository: "example-org/delta-api", PermissionClass: graph.PrivilegeAdmin,
		},
		{
			RuleID: "AT006", Severity: rules.SeverityHigh, Match: graph.MatchAllow,
			Description: "weak environment", RoleARN: "arn:aws:iam::123456789012:role/gamma",
			Repository: "example-org/gamma-api", Workflow: ".github/workflows/deploy.yml", Job: "deploy",
		},
	}
	// The first current finding matches the baseline identity only if the
	// baseline finding used the same fingerprint fields. Rebuild the matching
	// current finding from the baseline document.
	current[0] = base.Findings[0]
	diff := DiffBaseline(current, idx)
	if diff.Findings[0].BaselineState != "unchanged" {
		t.Fatalf("first state = %s", diff.Findings[0].BaselineState)
	}
	if diff.New != 2 {
		t.Fatalf("new = %d, findings = %+v", diff.New, diff.Findings)
	}

	worsened := base.Findings[0]
	worsened.PermissionClass = graph.PrivilegeAdmin
	diff = DiffBaseline([]rules.Finding{worsened}, idx)
	if diff.Worsened != 1 || diff.Findings[0].BaselineState != "updated" {
		t.Fatalf("worsened = %+v", diff)
	}
}

func TestWriteSARIFResultsSorted(t *testing.T) {
	t.Parallel()

	doc := Document{Findings: []rules.Finding{
		{RuleID: "AT008", Severity: rules.SeverityHigh, Match: "allow", Description: "untrusted trigger", Repository: "example-org/b"},
		{RuleID: "AT002", Severity: rules.SeverityHigh, Match: "allow", Description: "missing aud", Repository: "example-org/a"},
	}}
	var first bytes.Buffer
	if err := WriteSARIF(&first, doc); err != nil {
		t.Fatal(err)
	}
	var second bytes.Buffer
	if err := WriteSARIF(&second, doc); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatalf("sarif changed between writes")
	}
	at002 := bytes.Index(first.Bytes(), []byte(`"ruleId": "AT002"`))
	at008 := bytes.Index(first.Bytes(), []byte(`"ruleId": "AT008"`))
	if at002 < 0 || at008 < 0 || at002 > at008 {
		t.Fatalf("results are not sorted: %s", first.String())
	}
}
