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

func TestWriteSARIFRuleOrderStable(t *testing.T) {
	t.Parallel()

	doc := Document{Findings: []rules.Finding{
		{RuleID: "AT008", Severity: rules.SeverityHigh, Match: "allow", Description: "untrusted trigger"},
		{RuleID: "AT002", Severity: rules.SeverityHigh, Match: "allow", Description: "missing aud"},
		{RuleID: "AT006", Severity: rules.SeverityHigh, Match: "allow", Description: "weak environment"},
		{RuleID: "AT003", Severity: rules.SeverityHigh, Match: "allow", Description: "broad sub"},
	}}
	var first bytes.Buffer
	if err := WriteSARIF(&first, doc); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		var next bytes.Buffer
		if err := WriteSARIF(&next, doc); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first.Bytes(), next.Bytes()) {
			t.Fatalf("sarif output changed between writes:\n%s\n%s", first.Bytes(), next.Bytes())
		}
	}
	if !bytes.Contains(first.Bytes(), []byte(`"id": "AT002"`)) {
		t.Fatalf("sarif = %s", first.String())
	}
	at002 := bytes.Index(first.Bytes(), []byte(`"id": "AT002"`))
	at003 := bytes.Index(first.Bytes(), []byte(`"id": "AT003"`))
	at006 := bytes.Index(first.Bytes(), []byte(`"id": "AT006"`))
	at008 := bytes.Index(first.Bytes(), []byte(`"id": "AT008"`))
	if at002 >= at003 || at003 >= at006 || at006 >= at008 {
		t.Fatalf("rule order is not sorted: %s", first.String())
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
