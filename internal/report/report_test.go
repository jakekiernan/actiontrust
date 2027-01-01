package report

import "testing"

func TestDocumentZeroValue(t *testing.T) {
	t.Parallel()

	var d Document
	if d.Findings != nil {
		t.Fatal("expected nil findings on zero Document")
	}
}
