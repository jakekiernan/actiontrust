package graph

import "testing"

func TestGraphZeroValue(t *testing.T) {
	t.Parallel()

	var g Graph
	if g != (Graph{}) {
		t.Fatal("expected zero Graph")
	}
}
