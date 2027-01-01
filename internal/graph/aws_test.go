package graph

import "testing"

func TestStringFieldKnown(t *testing.T) {
	t.Parallel()

	if !(StringField{Value: "payments-deploy"}).Known() {
		t.Fatal("expected known field")
	}
	if (StringField{Unknown: true, Reason: "computed"}).Known() {
		t.Fatal("expected unknown field")
	}
}
