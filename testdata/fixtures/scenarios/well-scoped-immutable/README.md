# Well-scoped immutable deploy

Synthetic setup for `example-org/payments-api`.

- Subject format: immutable, `repo:example-org@1001/payments-api@2002`
- Trust policy pins `aud`, environment `prod`, `repository_id`, and `repository_owner_id`
- Role permission is a narrow `s3:PutObject`
- Environment `prod` has required reviewers and prevent-self-review

Terraform plan: `../../terraform/plan-json/well-scoped-immutable.json`
