package collect

import "testing"

func TestSnapshotZeroValue(t *testing.T) {
	t.Parallel()

	var s Snapshot
	if s != (Snapshot{}) {
		t.Fatal("expected zero Snapshot")
	}
}
