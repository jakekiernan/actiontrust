package collect

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseGCPPlan(t *testing.T) {
	t.Parallel()

	path := filepath.Join("..", "..", "testdata", "fixtures", "terraform", "plan-json", "gcp-wif-open.json")
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	snap, err := ParseTerraformPlan(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.GCP.Providers) != 1 || snap.GCP.Providers[0].Issuer.Value != "https://token.actions.githubusercontent.com" {
		t.Fatalf("gcp = %+v", snap.GCP)
	}
	if len(snap.GCP.Bindings) != 1 || len(snap.GCP.Bindings[0].Members) != 1 {
		t.Fatalf("bindings = %+v", snap.GCP.Bindings)
	}
}
