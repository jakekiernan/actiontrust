# Contributing

Thanks for considering a contribution to actiontrust.

## Current milestone

Milestone 0 is under review. Please discuss design changes against [docs/design.md](docs/design.md) and [docs/threat-model.md](docs/threat-model.md) before implementing collectors or rules.

## Development

```bash
make fmt-check
make vet
make test
make lint
make vuln
```

`make lint` requires golangci-lint v2.16.0:

```bash
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
```

`make vuln` runs govulncheck v1.11.0 through `go run` and needs network access. That scanner is built with Go 1.26 even though the module targets Go 1.24.

## Hard rules

- Use synthetic fixtures only. Fake account IDs such as `123456789012` and fake repositories such as `example-org/payments-api` are required.
- Do not commit employer code, configs, internal names, tokens, or production data.
- Keep GitHub Actions pinned by full commit SHA.
- Keep workflow `permissions:` least-privilege.
- Fork pull request workflows must stay offline and credential-free.
- Do not convert an `unknown` match into allow or deny.

## Pull requests

1. Open an issue or comment on the design docs if the change affects claim matching, unknown handling, or trust-policy evaluation.
2. Add or update tests for behavior changes, including negative cases.
3. Keep package boundaries described in the design doc.

## License

By contributing, you agree that your contributions are licensed under the Apache License 2.0.
