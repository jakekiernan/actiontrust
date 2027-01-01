# Fixtures

The Terraform parser reads `terraform/plan-json/`. GitHub fixtures are checked in for later collectors and are not parsed yet.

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
    pull-request-target-environment-subject/
    pull-request-target-subject-unknown/
    workflow-run-default-branch-subject/
    auto-created-environment/
    negated-iam-condition/
    hyphen-legacy-vulnerable/
    hyphen-legacy-safe/
    hyphen-immutable-vulnerable/
    hyphen-immutable-safe/
    colon-legacy-vulnerable/
    colon-legacy-safe/
    colon-immutable-vulnerable/
    colon-immutable-safe/
    wildcard-legacy-vulnerable/
    wildcard-legacy-safe/
    wildcard-immutable-vulnerable/
    wildcard-immutable-safe/
    format-legacy-vulnerable/
    format-immutable-vulnerable/
  orgs/
    example-org/
  golden/
    cli/
    json/
    sarif/
```

## Scenario rules

- Cover both GitHub subject formats on otherwise identical trust policies.
- Include a rename or transfer case where the repository ID stays the same and the owner ID changes.
- Include an unsupported IAM condition that must produce `unknown`.
- Include a `StringNotEquals` trust condition with multiple values, which IAM evaluates as NOR.
- Include a `pull_request_target` job with `environment: prod`, whose subject is the environment subject.
- Include a `pull_request_target` job with no environment, whose subject stays `unknown` until the formula is verified.
- Include a `workflow_run` job with no environment that can mint the default-branch subject.
- Keep `make demo` able to run the happy-path and at least one high-severity path fully offline.
- Cover AT015 with vulnerable and safe subjects in both legacy and immutable forms.
- Keep the org-wide bulk fixture able to show unchanged, new, and worsened SARIF baseline states.

## Naming

Use directory names that describe the security property, not an organization or product. Example: `weak-environment-admin-role`, not a real team or service name.
