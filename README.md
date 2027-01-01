# actiontrust

[![CI](https://github.com/jakekiernan/actiontrust/actions/workflows/ci.yml/badge.svg)](https://github.com/jakekiernan/actiontrust/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/jakekiernan/actiontrust/badge)](https://scorecard.dev/viewer/?uri=github.com/jakekiernan/actiontrust)

actiontrust finds GitHub Actions jobs that can assume a cloud role even though the repository, environment, or branch behind that trust is weakly protected. It is aimed at the gap between a cloud OIDC trust policy and the GitHub settings that decide who can mint a matching token.

A role can look pinned to `prod` while `prod` has no required reviewers, or while `pull_request_target` can reach a job with `id-token: write`. Workflow scanners such as [zizmor](https://zizmor.sh/) and cloud OIDC scanners such as [Rezonate github-oidc-checker](https://github.com/Rezonate-io/github-oidc-checker) and [TinderSec oidc-scanner-aws](https://github.com/TinderSec/oidc-scanner-aws) usually inspect one side. actiontrust is designed to correlate both sides into one graph.

AWS is the first cloud target. GCP Workload Identity Federation is planned later.

## Status

`actiontrust scan` reads a Terraform plan and an offline GitHub fixture directory, ranks findings, and can emit JSON or SARIF. `make demo` runs that path on the synthetic fixtures.

- Design: [docs/design.md](docs/design.md)
- Threat model: [docs/threat-model.md](docs/threat-model.md)
- Fixtures: [testdata/fixtures/README.md](testdata/fixtures/README.md)

## Quickstart

Requires Go 1.24 or later.

```bash
git clone https://github.com/jakekiernan/actiontrust.git
cd actiontrust
make build
./bin/actiontrust --help
./bin/actiontrust version
make test
make vet
```

`make lint` requires [golangci-lint](https://golangci-lint.run/) v2.16.0. `make vuln` runs govulncheck v1.11.0 and may download Go 1.26.12 for that scanner. `make demo` is still a placeholder until the Week 3 reporters land.

## License

Apache License 2.0. See [LICENSE](LICENSE).
