package report

import (
	"bytes"
	"testing"

	"github.com/jakekiernan/actiontrust/internal/rules"
)

func TestWriteSARIFValidates(t *testing.T) {
	t.Parallel()

	doc := Document{Findings: []rules.Finding{{
		RuleID:      "AT006",
		Severity:    rules.SeverityHigh,
		Match:       "allow",
		Description: "Environment subject is not gated",
		Workflow:    ".github/workflows/release.yml",
		Job:         "deploy",
	}}}
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, doc); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSARIF(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
}

func TestWriteSARIFEmptyFindings(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	if err := WriteSARIF(&buf, Document{}); err != nil {
		t.Fatal(err)
	}
}

func TestWriteTextAndJSON(t *testing.T) {
	t.Parallel()

	doc := Document{Findings: []rules.Finding{{
		RuleID:      "AT003",
		Severity:    rules.SeverityHigh,
		Match:       "allow",
		Description: "broad sub",
		RoleARN:     "arn:aws:iam::123456789012:role/payments-deploy",
	}}}
	var text bytes.Buffer
	if err := WriteText(&text, doc); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(text.Bytes(), []byte("AT003")) {
		t.Fatalf("text = %s", text.String())
	}
	var js bytes.Buffer
	if err := WriteJSON(&js, doc); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(js.Bytes(), []byte(`"rule_id": "AT003"`)) {
		t.Fatalf("json = %s", js.String())
	}
}
