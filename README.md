# actiontrust

[![CI](https://github.com/jakekiernan/actiontrust/actions/workflows/ci.yml/badge.svg)](https://github.com/jakekiernan/actiontrust/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/jakekiernan/actiontrust/badge)](https://scorecard.dev/viewer/?uri=github.com/jakekiernan/actiontrust)

actiontrust finds GitHub Actions jobs that can assume a cloud role even though the repository, environment, or branch behind that trust is weakly protected.

A role can allow `repo:example-org/payments-api:environment:prod` while `prod` has no required reviewers, or while `pull_request_target` can reach a job with `id-token: write`. Workflow scanners and cloud OIDC scanners usually inspect one side. actiontrust joins both sides.

AWS IAM is the primary cloud target. GCP Workload Identity Federation provider conditions and service-account bindings are checked from Terraform plans.

## Quickstart

Requires Go 1.24 or later.

```bash
git clone https://github.com/jakekiernan/actiontrust.git
cd actiontrust
make demo
```

`make demo` scans the synthetic vulnerable fixture, prints findings and a proposed trust diff, then scans the well-scoped fixture.

Example output from the vulnerable fixture:

```text
AT003 high allow admin
  sub wildcard is broader than one repository, ref, or environment
  role: arn:aws:iam::123456789012:role/payments-deploy
AT006 high allow admin
  Environment subject is not gated by required reviewers, or admins can bypass, or self-review is allowed
  path: .github/workflows/release.yml deploy
AT008 high allow admin
  Untrusted trigger can reach a job with id-token: write that matches a role
  path: .github/workflows/release.yml deploy
```

Scan a plan and an offline GitHub fixture directory:

```bash
./bin/actiontrust scan \
  --plan testdata/fixtures/terraform/plan-json/vulnerable-legacy-wildcard.json \
  --github-dir testdata/fixtures/scenarios/weak-environment-admin-role/github \
  --format sarif
```

`--format` is `text`, `json`, or `sarif`. `--aws` reads live IAM with the default credential chain and the policy in [docs/aws-readonly-policy.json](docs/aws-readonly-policy.json).

`--org-dir` scans every repository fixture under a directory against one plan. `--baseline` compares the current SARIF identities with a stored SARIF file and exits 1 only when a finding is new or worsened. Pre-existing findings stay in the report with `baselineState` `unchanged`.

AT015 reports OIDC `sub` strings whose hyphen or colon delimiters, identity wildcards, or mixed legacy and immutable formats make a literal match ambiguous. Exact `repo:OWNER/REPO:...` and `repo:OWNER@OWNER-ID/REPO@REPO-ID:...` subjects are not AT015 findings.

## Architecture

```mermaid
flowchart LR
  TF[Terraform plan] --> Collect
  GH[GitHub fixtures or API] --> Collect
  AWS[Read-only IAM] --> Collect
  Collect --> Match[Claim matching]
  Match --> Rules
  Rules --> Rank
  Rank --> Out[CLI / JSON / SARIF]
  Rank --> Diff[Trust diff]
```

## Docs

- [docs/design.md](docs/design.md)
- [docs/threat-model.md](docs/threat-model.md)
- [docs/verify-release.md](docs/verify-release.md)
- [examples/](examples/)
- [testdata/fixtures/README.md](testdata/fixtures/README.md)

`make lint` requires [golangci-lint](https://golangci-lint.run/) v2.16.0. `make vuln` runs govulncheck v1.11.0 and may download Go 1.26.12.

## License

Apache License 2.0. See [LICENSE](LICENSE).
