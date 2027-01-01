package collect

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadGitHubFixtures(t *testing.T) {
	t.Parallel()

	dir := filepath.Join("..", "..", "testdata", "fixtures", "scenarios", "well-scoped-immutable", "github")
	inv, err := ReadGitHub(GitHubOptions{FixtureDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if inv.Repository.SubClaimPrefix != "repo:example-org@1001/payments-api@2002" {
		t.Fatalf("prefix = %q", inv.Repository.SubClaimPrefix)
	}
	if len(inv.Workflows) != 1 || len(inv.Workflows[0].Jobs) != 1 {
		t.Fatalf("workflows = %+v", inv.Workflows)
	}
	if inv.Workflows[0].Jobs[0].Environment != "prod" {
		t.Fatalf("job = %+v", inv.Workflows[0].Jobs[0])
	}
	if len(inv.Environments) != 1 || !inv.Environments[0].RequiredReviewers {
		t.Fatalf("environments = %+v", inv.Environments)
	}
}

func TestLoadGitHubFixturesMissingRepository(t *testing.T) {
	t.Parallel()

	src := filepath.Join("..", "..", "testdata", "fixtures", "scenarios", "well-scoped-immutable", "github")
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "repository.json")); err != nil {
		t.Fatal(err)
	}
	inv, err := ReadGitHub(GitHubOptions{FixtureDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if inv.Repository.FullName() != "" {
		t.Fatalf("repo = %+v", inv.Repository)
	}
	found := false
	for _, missing := range inv.Missing {
		if missing == "repository identity" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing = %v", inv.Missing)
	}
	if len(inv.Workflows) != 1 {
		t.Fatalf("workflows = %+v", inv.Workflows)
	}
}

func TestCollectGitHubAPI(t *testing.T) {
	t.Parallel()

	workflow := "name: deploy\non:\n  push:\n    branches: [main]\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    permissions:\n      id-token: write\n    steps:\n      - run: echo hi\n"
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/example-org/payments-api", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"id":             2002,
			"name":           "payments-api",
			"default_branch": "main",
			"visibility":     "private",
			"owner":          map[string]any{"login": "example-org", "id": 1001},
		})
	})
	mux.HandleFunc("/repos/example-org/payments-api/actions/oidc/customization/sub", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"use_default":           true,
			"use_immutable_subject": true,
			"sub_claim_prefix":      "repo:example-org@1001/payments-api@2002",
		})
	})
	mux.HandleFunc("/repos/example-org/payments-api/actions/permissions/workflow", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"default_workflow_permissions": "read"})
	})
	mux.HandleFunc("/repos/example-org/payments-api/actions/permissions/fork-pr-workflows-private-repos", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"send_write_tokens_to_workflows": false})
	})
	mux.HandleFunc("/repos/example-org/payments-api/contents/.github/workflows", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, []map[string]any{{"name": "deploy.yml", "path": ".github/workflows/deploy.yml", "type": "file"}})
	})
	mux.HandleFunc("/repos/example-org/payments-api/contents/.github/workflows/deploy.yml", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(workflow))})
	})
	mux.HandleFunc("/repos/example-org/payments-api/environments", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"environments": []map[string]any{{
			"name": "prod",
			"protection_rules": []map[string]any{{
				"type":                "required_reviewers",
				"prevent_self_review": true,
				"reviewers":           []map[string]any{{"type": "User"}},
			}},
		}}})
	})
	mux.HandleFunc("/repos/example-org/payments-api/rulesets", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, []map[string]any{})
	})
	mux.HandleFunc("/repos/example-org/payments-api/branches/main/protection", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	inv, err := ReadGitHub(GitHubOptions{
		Owner:      "example-org",
		Repo:       "payments-api",
		Token:      "test-token",
		BaseURL:    server.URL,
		HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if inv.Repository.ID != 2002 || !inv.Repository.SubjectKnown {
		t.Fatalf("repo = %+v", inv.Repository)
	}
	if len(inv.Workflows) != 1 {
		t.Fatalf("workflows = %+v", inv.Workflows)
	}
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
