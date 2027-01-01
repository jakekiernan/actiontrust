package collect

import "testing"

func TestSnapshotZeroValue(t *testing.T) {
	t.Parallel()

	var s Snapshot
	if s.AWS.Roles != nil || s.AWS.Providers != nil {
		t.Fatal("expected empty AWS inventory")
	}
}
