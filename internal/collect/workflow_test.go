package collect

import "testing"

func TestParseWorkflowPermissionsAndTriggers(t *testing.T) {
	t.Parallel()

	wf, err := parseWorkflow("release.yml", []byte(`
name: release
on:
  pull_request_target:
  workflow_run:
    workflows: [ci]
permissions:
  contents: read
  id-token: write
jobs:
  deploy:
    environment: prod
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/payments-deploy
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(wf.Triggers) != 2 {
		t.Fatalf("triggers = %+v", wf.Triggers)
	}
	if !wf.Permissions.Set || wf.Permissions.Scopes["id-token"] != "write" {
		t.Fatalf("permissions = %+v", wf.Permissions)
	}
	if len(wf.Jobs) != 1 || wf.Jobs[0].Environment != "prod" || !wf.Jobs[0].ChecksOutUntrusted {
		t.Fatalf("job = %+v", wf.Jobs)
	}
	if wf.Jobs[0].Audience != "sts.amazonaws.com" {
		t.Fatalf("audience = %q", wf.Jobs[0].Audience)
	}
}
