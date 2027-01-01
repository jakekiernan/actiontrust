# actiontrust

Find over-permissive trust between GitHub Actions and cloud OIDC roles before merge.

A cloud role's trust policy can look tightly scoped while the GitHub repository, environment, or branch it trusts has no required reviewers, no branch rules, or an untrusted trigger such as `pull_request_target` that can reach a privileged job. Existing tools usually inspect one side of that relationship: [zizmor](https://zizmor.sh/) audits workflows, and cloud OIDC scanners such as [Rezonate github-oidc-checker](https://github.com/Rezonate-io/github-oidc-checker) and [TinderSec oidc-scanner-aws](https://github.com/TinderSec/oidc-scanner-aws) inspect trust policies. actiontrust correlates both sides into one graph and reports where a weak GitHub setting grants real cloud permissions.

AWS is the first cloud target. GCP Workload Identity Federation is planned later.

## Status

Milestone 0 is a design and skeleton release for review. Collectors, claim matching, rules, and reports are not implemented yet.

- Design: [docs/design.md](docs/design.md)
- Threat model: [docs/threat-model.md](docs/threat-model.md)
- Fixture layout plan: [testdata/fixtures/README.md](testdata/fixtures/README.md)

## Requirements

- Go 1.24 or later
- Optional: [golangci-lint](https://golangci-lint.run/) v2.16.0 for `make lint`

## Build and test

```bash
make build
make test
make vet
make lint
make demo
```

`make demo` is an offline placeholder until fixture-backed scanning lands.

## License

Apache License 2.0. See [LICENSE](LICENSE).
