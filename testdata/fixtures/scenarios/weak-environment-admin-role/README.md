# Vulnerable legacy wildcard admin role

Synthetic setup for `example-org/payments-api`.

- Subject format: legacy, `repo:example-org/payments-api`
- Trust policy uses `StringLike` on `repo:example-org/payments-api:*` and does not pin `aud`
- Inline policy allows `Action: *` on `Resource: *`
- Workflow grants `id-token: write` on `pull_request_target` and checks out the pull request head
- Environment `prod` has no protection rules

Terraform plan: `../../terraform/plan-json/vulnerable-legacy-wildcard.json`
