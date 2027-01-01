# Fixture layout plan

Milestone 0 defines the layout. Fixture files themselves land with the collectors.

All fixtures are synthetic. Use fake account IDs such as `123456789012` and fake repositories such as `example-org/payments-api`. Never copy live IAM policies, tokens, or employer data.

```
testdata/fixtures/
  README.md
  subjects/
    legacy-name-based/          # repo:example-org/payments-api:...
    immutable-id-based/         # repo:example-org@1001/payments-api@2002:...
    custom-include-claim-keys/  # customized sub templates
  terraform/
    plan-json/                  # aws_iam_role trust + attached policies
  github/
    workflows/                  # push, pull_request, pull_request_target, reusable
    environments/               # with and without required reviewers
    rulesets/
    branch-protection/
    oidc-customization/         # use_immutable_subject, sub_claim_prefix
  aws/
    trust-policies/             # StringEquals, StringLike, missing sub/aud
    permission-policies/        # admin / write / read ranking cases
  scenarios/
    weak-environment-admin-role/
    untrusted-trigger-id-token/
    renamed-or-transferred-repo/
    orphaned-role/
    unsupported-condition-unknown/
  golden/
    cli/
    json/
    sarif/
```

## Scenario rules

- Cover both GitHub subject formats on otherwise identical trust policies.
- Include a rename or transfer case where the repository ID stays the same and the owner ID changes.
- Include an unsupported IAM condition that must produce `unknown`.
- Keep `make demo` able to run the happy-path and at least one high-severity path fully offline.

## Naming

Use directory names that describe the security property, not an organization or product. Example: `weak-environment-admin-role`, not a real team or service name.
