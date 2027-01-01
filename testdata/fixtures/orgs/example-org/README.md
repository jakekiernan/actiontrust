# example-org bulk scan

Synthetic organization with four repositories.

- `alpha-api`: exact immutable environment subject
- `beta-api`: repository-scoped `sub` wildcard, pre-existing in the baseline
- `gamma-api`: environment subject without required reviewers, absent from the baseline
- `delta-api`: repository-scoped `sub` wildcard whose baseline permission class is read and whose current role is admin

Scan:

```bash
actiontrust scan --plan testdata/fixtures/orgs/example-org/plan.json --org-dir testdata/fixtures/orgs/example-org/repos --baseline testdata/fixtures/orgs/example-org/baseline.sarif --format sarif
```
