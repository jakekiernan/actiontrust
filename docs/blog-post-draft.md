# Finding the GitHub settings that make an OIDC role assumable

I built actiontrust because a cloud trust policy and a GitHub repository can each look careful and still combine into a path I would not accept in review.

A role can allow `sts:AssumeRoleWithWebIdentity` only when `sub` is `repo:example-org/payments-api:environment:prod`. That condition is exact. It does not say who can mint that subject. If `prod` has no required reviewers, or if `pull_request_target` can run a job that names `prod` and holds `id-token: write`, the pin is not the control I thought it was.

GitHub also changed the default subject. Repositories created after 15 July 2026, and repositories renamed or transferred after that date, emit `repo:OWNER@OWNER-ID/REPO@REPO-ID:...`. Older repositories keep the name-based subject unless they opt in. A checker that understands only one format will miss both a broken deploy and leftover name-based trust.

actiontrust reads a Terraform plan, and optionally live IAM, plus GitHub workflows, environments, rulesets, and the repository's `sub_claim_prefix`. It predicts the tokens a job can mint, evaluates the trust policy with IAM condition rules, and reports the join. Unsupported conditions stay `unknown`. I would rather show a gap in the evidence than guess allow or deny.

The first useful output is small: the finding, the workflow and job, the role, and a proposed trust diff that keeps the intended deploy subject. The diff does not fix GitHub. If the environment is unprotected, the report still says so.

The fixtures in the repository are synthetic. Account `123456789012` and `example-org/payments-api` are not real systems.

I still want a verified `pull_request_target` subject formula from GitHub. Until that exists, a job on that trigger with no environment stays `unknown`.
