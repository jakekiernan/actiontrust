# Examples

Synthetic AWS and GitHub setups for `example-org/payments-api`. No live credentials.

- `vulnerable/`: wildcard `sub`, no `aud` pin, unprotected `prod`, `pull_request_target` with `id-token: write`
- `fixed/`: immutable environment subject, repository ID conditions, reviewed `prod`, deploy on `push` to `main`

Scan the matching fixtures:

```bash
./bin/actiontrust scan \
  --plan testdata/fixtures/terraform/plan-json/vulnerable-legacy-wildcard.json \
  --github-dir testdata/fixtures/scenarios/weak-environment-admin-role/github
```
