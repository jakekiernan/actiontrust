# Demo script

Target length: about three minutes. Use only the synthetic fixtures in this repository.

1. Show the vulnerable trust policy: `repo:example-org/payments-api:*` and no `aud` pin.
2. Show `release.yml`: `pull_request_target`, checkout of the pull request head, `environment: prod`, `id-token: write`.
3. Show `prod` with no required reviewers and administrator bypass enabled.
4. Run `make demo`. Read AT002, AT003, AT006, and AT008. The role ranks `admin`.
5. Show the proposed trust diff. The deploy subject becomes `repo:example-org/payments-api:environment:prod`. Say that the GitHub environment is still unprotected until reviewers are required.
6. Run the well-scoped fixture. It reports no findings.
7. Optional: show `examples/fixed/trust-policy.json` with the immutable subject and repository IDs.

Do not use a real organization, account, or token.
