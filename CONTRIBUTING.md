# Contributing

Thanks for considering a contribution to actiontrust.

## Current milestone

Milestone 0 is under review. Please discuss design changes against [docs/design.md](docs/design.md) and [docs/threat-model.md](docs/threat-model.md) before implementing collectors or rules.

## Development

```bash
make test
make vet
make lint
```

`make lint` requires golangci-lint v2.16.0.

## Hard rules

- Use synthetic fixtures only. Fake account IDs such as `123456789012` and fake repositories such as `example-org/payments-api` are required.
- Do not commit employer code, configs, internal names, tokens, or production data.
- Keep GitHub Actions pinned by full commit SHA.
- Keep workflow `permissions:` least-privilege.
- Fork pull request workflows must stay offline and credential-free.

## Pull requests

1. Open an issue or comment on the design docs if the change affects claim matching, unknown handling, or trust-policy evaluation.
2. Add or update tests for behavior changes.
3. Keep package boundaries described in the design doc.

## License

By contributing, you agree that your contributions are licensed under the Apache License 2.0.
