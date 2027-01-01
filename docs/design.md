# actiontrust design

Architecture, claim matching, and the tradeoffs behind them. The scanner collects Terraform and GitHub inputs, matches claims, ranks findings, and can read live IAM. GCP provider conditions are checked from the same plan.

All examples use synthetic identifiers: AWS account `123456789012`, organization `example-org`, repository `payments-api`.

## Problem

GitHub Actions can assume a cloud role by presenting a short-lived OIDC token. The cloud trust policy decides which token claims are acceptable. The GitHub repository decides who can cause that token to be minted: branch rules, environment reviewers, workflow triggers, and `id-token: write`.

Those two control planes drift apart. A trust policy such as:

```json
{
  "Effect": "Allow",
  "Principal": {
    "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
  },
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": {
    "StringEquals": {
      "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
      "token.actions.githubusercontent.com:sub": "repo:example-org/payments-api:environment:prod"
    }
  }
}
```

looks scoped to `prod`. If the `prod` environment has no required reviewers, allows administrator bypass, and a workflow on `pull_request_target` can reach a job with `id-token: write`, an untrusted change can still obtain the role. A job that names an environment receives an environment subject even when the trigger is `pull_request_target`.

Existing tools usually inspect one side:

- [zizmor](https://zizmor.sh/) audits GitHub Actions workflows.
- [Rezonate github-oidc-checker](https://github.com/Rezonate-io/github-oidc-checker) and [TinderSec oidc-scanner-aws](https://github.com/TinderSec/oidc-scanner-aws) inspect cloud trust policies.

actiontrust correlates both sides into one graph and reports where a weak GitHub setting grants real cloud permissions.

GitHub also changed the default OIDC `sub` claim. Repositories created after 15 July 2026, and repositories renamed or transferred after that date, use an immutable subject that includes owner and repository IDs. Older repositories keep the legacy name-based subject unless they opt in. A correlator that understands only one format will miss both broken deploys and leftover name-based trust. See [Claim matching](#claim-matching).

## Goals

- Collect GitHub workflow, environment, ruleset, branch-protection, and OIDC subject settings, plus AWS role trust and permission policies from Terraform plan JSON and optional read-only live IAM.
- Build a graph: workflow → job → possible token claims → matching cloud role → permissions.
- Detect the MVP misconfigurations listed in [Rules](#rules).
- Rank findings by the matched role's actual permissions: admin, write, or read.
- Emit human CLI output, JSON, and SARIF for GitHub code scanning.
- Generate Terraform diffs that tighten trust while preserving the intended deploy path.
- Treat unsupported conditions and missing inputs as `unknown`, never as a silent allow or deny.
- Keep `make demo` fully offline on synthetic fixtures.
- Cover both legacy and immutable GitHub subject formats in tests.

## Non-goals

- Replacing zizmor as a general GitHub Actions auditor. actiontrust consumes workflow facts that affect OIDC reachability.
- Auto-applying IAM or GitHub changes.
- Supporting every cloud in the MVP. AWS is first. GCP Workload Identity Federation checks cover provider `attribute_condition` and service-account impersonation bindings in Terraform plans.
- Full IAM policy simulation, including every SCP, permission boundary, and session-policy interaction, in the first release.
- GitHub Enterprise Server. Immutable subject claims are documented as unavailable on GHES.
- Executing untrusted workflow code or requesting live OIDC tokens during a scan.
- Using employer, customer, or production data in fixtures or examples.
- Proving that a required reviewer will reject a malicious change. Reviewers are a gate, not a guarantee.

## Architecture

```mermaid
flowchart LR
  subgraph inputs [Inputs]
    TF[Terraform plan JSON]
    AWS[Read-only AWS IAM]
    GH[GitHub API or checkout]
    FX[Offline fixtures]
  end

  subgraph collect [internal/collect]
    C1[AWS trust and permission snapshot]
    C2[GitHub workflow and protection snapshot]
  end

  subgraph graphpkg [internal/graph]
    G1[Enumerate job claim sets]
    G2[Match IAM trust conditions]
    G3[Attach role permissions]
  end

  subgraph rulespkg [internal/rules]
    R1[Evaluate rules]
    R2[Mark unknown]
    R3[Rank by permission class]
  end

  subgraph reportpkg [internal/report]
    O1[CLI]
    O2[JSON]
    O3[SARIF]
    O4[Terraform diff]
  end

  TF --> C1
  AWS --> C1
  GH --> C2
  FX --> C1
  FX --> C2
  C1 --> G1
  C2 --> G1
  G1 --> G2 --> G3 --> R1 --> R2 --> R3
  R3 --> O1
  R3 --> O2
  R3 --> O3
  R3 --> O4
```

Scan flow:

1. Collectors produce typed snapshots and record which inputs were missing or unauthorized.
2. The graph enumerates claim sets each job can mint, then evaluates each candidate role trust policy against those claim sets.
3. Rules inspect matched paths, GitHub protections, subject-format consistency, and leftover roles.
4. Permission ranking orders findings by the role's permission class. Ranking does not drop a confirmed trust bug.
5. Report writers render findings. Fix generation proposes a Terraform diff only when the intended deploy path is known.

`actiontrust scan --plan PATH --github-dir DIR` runs the offline path. `--org-dir DIR` scans each repository fixture subdirectory against the same plan. `--format` selects text, JSON, or SARIF. `--baseline PATH` marks each SARIF result `new`, `unchanged`, or `updated` and fails only on new or worsened findings.

## Package boundaries

| Package | Owns | Does not own |
| --- | --- | --- |
| `cmd/actiontrust` | Flags, I/O, exit codes, wiring | Policy evaluation |
| `internal/collect` | Reading Terraform, AWS, GitHub, and fixtures into snapshots | Matching or findings |
| `internal/graph` | Nodes, edges, claim-set enumeration, trust matching, permission attachment | Rule IDs and report formats |
| `internal/rules` | Rule registry, evaluation, unknown results, ranking inputs | Cloud or GitHub API calls |
| `internal/report` | CLI, JSON, SARIF, Terraform diffs | Re-evaluating trust |

Collectors fail closed on parse errors for a given document and continue with the rest of the inventory when that is safe. A missing GitHub environment payload does not become "environment has reviewers". It becomes missing evidence, and rules that need that evidence emit `unknown`.

`internal` packages keep the scanner implementation private. A later GitHub Action and demo harness call the CLI.

These contracts are in code:

- `graph.MatchResult` is `allow`, `deny`, or `unknown`.
- `graph.SubjectFormat` is `legacy`, `immutable`, `custom`, or `unknown`.
- `rules.Finding` carries rule ID, severity, and match result.

## Data model

The graph is a directed correlation model, not a general cloud inventory. The model has to carry every fact the planned rules read. A rule that needs a field the graph does not store cannot be implemented without guessing.

### Nodes

| Node | Identity | Key fields |
| --- | --- | --- |
| `Repository` | `owner/name` plus numeric `repository_id` and `repository_owner_id` | visibility, default branch, default workflow permissions, fork-PR token policy, OIDC `sub_claim_prefix`, `use_immutable_subject`, custom `include_claim_keys` |
| `Workflow` | repository + path | triggers, trigger filters, workflow-level `permissions` |
| `Job` | workflow + job ID | effective `permissions`, `environment`, `if`, `needs`, reusable workflow ref, checkout refs, steps that execute repository or artifact content |
| `Trigger` | workflow + event name | `push`, `pull_request`, `pull_request_target`, `workflow_run`, `issue_comment`, `schedule`, `workflow_dispatch`, and others |
| `Environment` | repository + name | required reviewers, prevent self-review, wait timer, administrator bypass, deployment branch policy, custom protection rules, whether the environment was auto-created |
| `RefProtection` | repository + ref pattern | rulesets and classic branch protection: required reviews, status checks, restrict pushes, bypass actors |
| `ClaimSet` | job + trigger + ref or environment | predicted `sub`, `aud`, `event_name`, `ref`, `ref_protected`, `environment`, `repository_id`, `repository_owner_id`, `job_workflow_ref`, `workflow`, subject format, prediction confidence |
| `OIDCProvider` | issuer URL | client ID list registered on the IAM OIDC provider |
| `CloudRole` | AWS role ARN | trust policy statements, including `Sid`, `Effect`, `Principal`, `NotPrincipal`, `Action`, `NotAction`, and `Condition` |
| `PermissionSet` | role ARN | attached managed policies, inline policies, permission boundary |
| `Finding` | rule ID + graph path | severity, permission class, match result, evidence, unknown reasons, fix hint |

### Edges

- `Repository` contains `Workflow`, `Environment`, `RefProtection`, and `Trigger` through workflows.
- `Workflow` contains `Job`.
- `Job` may target `Environment`.
- `Job` depends on other jobs through `needs`.
- `Job` emits one or more `ClaimSet` nodes, one per reachable trigger and ref or environment.
- `ClaimSet` matches `CloudRole` with result `allow`, `deny`, or `unknown`, and records the statement that decided it.
- `CloudRole` trusts an `OIDCProvider` and has a `PermissionSet`.
- `Finding` cites the path that justified it.

### Match result

```text
allow    every evaluated condition is understood and satisfied, and no understood deny applies
deny     an understood allow condition failed, or an understood deny applies
unknown  a condition, claim, deny, or required GitHub fact cannot be evaluated, and no understood deny already decided the statement
```

`unknown` is a first-class result. Downstream rules may still report a separate finding about missing evidence. They must not convert `unknown` into `allow` to "be safe" or into `deny` to "reduce noise".

If one candidate claim set is `allow` and another is `unknown`, the job-to-role edge is `allow` for the proven path and still records the unknown path. A rule that needs a definite negative, such as "no workflow can assume this role", requires every candidate to be `deny`.

### Subject format

```text
legacy:     repo:OWNER/REPO:CONTEXT
immutable:  repo:OWNER@OWNER-ID/REPO@REPO-ID:CONTEXT
```

GitHub documents this precedence for the default subject:

1. If the job references an environment, `CONTEXT` is `environment:NAME`.
2. Otherwise, if the workflow was triggered by a `pull_request` event, `CONTEXT` is `pull_request`.
3. Otherwise, `CONTEXT` is `ref:refs/heads/BRANCH` or `ref:refs/tags/TAG`.

Colons inside metadata values are encoded as `%3A`.

GitHub's OIDC reference names the `pull_request` event for the second case. It does not publish a separate subject formula for `pull_request_target`, `pull_request_review`, or `pull_request_review_comment`. The variables reference says `pull_request_target` uses the base branch ref, while the events table says that event's `GITHUB_REF` is the default branch. Those two GitHub pages disagree. Until a fixture or a documented claim dump settles the `sub` value, a job with no environment on `pull_request_target` produces an `unknown` subject prediction. The matcher must not silently treat that job as `:pull_request` or as `ref:refs/heads/<base>`.

`workflow_run`, `issue_comment`, and `schedule` run on the default branch according to the events reference. If the job has no environment, the predicted subject is the default-branch ref, with `event_name` recorded separately. AWS's documented GitHub condition keys do not include `event_name`, so a trust policy that allows the default-branch subject also allows those events unless some other collected claim distinguishes them.

Custom subject templates replace the default. When `include_claim_keys` is present, the graph builds `sub` from those keys. For repositories on the immutable format, GitHub documents that owner and repository IDs remain in the `repo` segment even when claims are customized.

## Collectors

### Terraform plan JSON

Primary AWS input for pull-request review. Parse planned `aws_iam_role` resources for `assume_role_policy`, managed policy attachments, inline policies, and permission boundaries. Prefer the planned values over state so a PR can be evaluated before apply. Also parse `aws_iam_openid_connect_provider` client ID lists when the plan contains them.

Role policy resources (`aws_iam_role_policy`, `aws_iam_role_policy_attachment`) may name the role by name or by ARN. The parser normalizes a role ARN to the role name, including ARNs that contain a path such as `arn:aws:iam::123456789012:role/service/payments-deploy`.

A managed policy referenced by ARN but not defined in the same plan stays `unknown`. The reason notes that live AWS collection can resolve the document. Four well-known AWS managed policies are the exception: the document stays `unknown`, and the parser records a privilege class so ranking can run offline:

| ARN | Privilege class |
| --- | --- |
| `arn:aws:iam::aws:policy/AdministratorAccess` | `admin` |
| `arn:aws:iam::aws:policy/IAMFullAccess` | `admin` |
| `arn:aws:iam::aws:policy/PowerUserAccess` | `write` |
| `arn:aws:iam::aws:policy/ReadOnlyAccess` | `read` |

The same policy path is recognized in other partitions. Limits of that table:

- AWS can change a managed policy document. The class is a ranking hint, not the current policy JSON.
- Unlisted AWS managed policies, and every customer-managed policy, stay `unknown` until the document is in the plan or live AWS collection resolves it.
- A customer-managed policy that reuses one of these names is not treated as well-known.
- The parser does not invent policy statements for these ARNs.

Plan JSON larger than 64 MiB is rejected by default. Plan files are untrusted input; an unbounded read is a memory DoS. Override the cap with `collect.WithMaxPlanBytes`. Oversized input is rejected, not truncated. The scan command should expose the same limit.

Limitations that become `unknown` or partial inventory:

- Trust policies computed at apply time from unknown values
- Policies attached outside the plan
- Managed policy documents that are neither in the plan nor in the well-known table
- Permission boundaries or SCPs not present in the plan
- OIDC provider client IDs absent from the plan

### Read-only live AWS IAM

Optional. Intended actions are list and get only, for example `iam:ListRoles`, `iam:GetRole`, `iam:ListAttachedRolePolicies`, `iam:GetPolicy`, `iam:GetPolicyVersion`, `iam:ListRolePolicies`, `iam:GetRolePolicy`, `iam:ListOpenIDConnectProviders`, and `iam:GetOpenIDConnectProvider`. The collector never calls `sts:AssumeRole` on scanned deployment roles and never writes IAM.

Live collection is for default-branch or scheduled scans. Fork pull requests do not receive AWS credentials. The minimal policy is `docs/aws-readonly-policy.json`: list and get on roles, role policies, managed policy versions, and OIDC providers. The collector never calls `sts:AssumeRole`.

### GitHub

From a local checkout: workflow YAML under `.github/workflows`.

From the API, read-only:

- Repository metadata, including numeric IDs
- `GET /repos/{owner}/{repo}/actions/oidc/customization/sub` for `use_default`, `include_claim_keys`, `use_immutable_subject`, and `sub_claim_prefix`
- Environments, deployment branch policies, and protection rules
- Rulesets and classic branch protection
- Organization OIDC customization when the token can read it
- Repository and organization default workflow permissions when the token can read them

On 1 January 2027 the public customization endpoint returned:

```json
{"use_default":true,"use_immutable_subject":true,"sub_claim_prefix":"repo:jakekiernan@26561911/actiontrust@1520889158"}
```

for this repository, created after 15 July 2026, and:

```json
{"use_default":true,"use_immutable_subject":false,"sub_claim_prefix":"repo:octocat/Hello-World"}
```

for `octocat/Hello-World`, which still uses the legacy prefix. The collector should trust `sub_claim_prefix` from GitHub over a locally reconstructed prefix.

Branch protection reads can require Administration permission. If the token cannot read protections, environment and branch rules that affect a finding become `unknown`.

Workflow files larger than a fixed collector limit are rejected as input errors. The limit exists so a hostile checkout cannot exhaust memory during a scan. The exact limit is an implementation constant, not a silent truncation.

## Claim matching

Claim matching answers: given this job's possible tokens, does this role trust policy allow `sts:AssumeRoleWithWebIdentity`?

### GitHub subject formats

GitHub documents two default `sub` formats on github.com.

Legacy name-based format, still used by repositories created before 15 July 2026 that have not opted in:

```text
repo:example-org/payments-api:ref:refs/heads/main
repo:example-org/payments-api:environment:prod
repo:example-org/payments-api:pull_request
```

Immutable format, used by repositories created after 15 July 2026, repositories renamed or transferred after that date, and repositories or organizations that opt in:

```text
repo:example-org@1001/payments-api@2002:ref:refs/heads/main
repo:example-org@1001/payments-api@2002:environment:prod
```

The `@` separator is used because `@` cannot appear in GitHub user or repository names. Owner and repository IDs are assigned once and are not reused. After a transfer, the owner name and owner ID become the new owner's; the repository ID stays the same.

Sources:

- [OpenID Connect reference](https://docs.github.com/en/actions/reference/security/oidc), "Immutable subject claims" and "Example subject claims"
- [OpenID Connect overview](https://docs.github.com/en/actions/concepts/security/openid-connect)
- [Configuring OpenID Connect in Amazon Web Services](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws)
- [Immutable subject claims for GitHub Actions OIDC tokens](https://blog.github.com/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/), including the 10 June 2026 note that the name/ID delimiter is `@`
- [REST API endpoints for GitHub Actions OIDC](https://docs.github.com/en/rest/actions/oidc) for `use_immutable_subject`
- [Events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows) for `GITHUB_REF` on `pull_request_target` and `workflow_run`
- [Variables reference](https://docs.github.com/en/actions/reference/workflows-and-actions/variables) for `GITHUB_REF` and `GITHUB_REF_PROTECTED`

The changelog states that a preview endpoint shows the subject prefix. The live repository customization response includes `sub_claim_prefix`, which actiontrust will treat as the authoritative prefix.

Immutable subjects are not available on GitHub Enterprise Server.

### Building candidate claim sets

For each job:

1. Resolve effective permissions. Start from the repository default. A workflow-level `permissions` block replaces that default. A job-level `permissions` block replaces the workflow-level block; it does not merge with it. Any scope omitted from an explicit block is `none`. See [workflow syntax permissions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions).
2. Requesting an OIDC token requires `id-token: write`. If the effective permission is not `write`, the job emits no claim set. If the default cannot be collected and neither the workflow nor the job sets `permissions`, reachability is `unknown`.
3. For a `pull_request` event from a fork, GitHub documents that write permissions are reduced unless the repository sends write tokens to fork pull requests. `id-token` has no `read` level, so a fork `pull_request` job is treated as unable to mint an OIDC token unless that setting is known to be enabled. If the setting cannot be read, the result is `unknown`.
4. `pull_request_target` runs in the base repository context and can receive write permissions, including `id-token: write`, even for fork pull requests. See [Securely using pull_request_target](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target).
5. Resolve subject format from `sub_claim_prefix` when available. Otherwise use collected IDs and `use_immutable_subject`. If the format cannot be determined, matching against `sub` is `unknown`.
6. Enumerate triggers that can start the workflow, including trigger filters.
7. If the job sets `environment`, emit environment subjects. Environment names are case-insensitive on GitHub; the matcher compares the predicted claim to the policy with the policy operator's case rules. If the environment name is an expression that cannot be resolved, emit `unknown`.
8. If the job has no environment and the trigger is `pull_request`, emit the `pull_request` subject.
9. If the job has no environment and the trigger is `pull_request_target`, the subject prediction is `unknown` until the claim shape is verified. Record both the documented `GITHUB_REF` facts and the missing OIDC formula.
10. Otherwise emit ref subjects for refs the trigger and branch filters can select. `workflow_run`, `issue_comment`, and `schedule` use the default branch. Unresolved filters widen the candidate set only when the widening is explicit; otherwise `unknown`.
11. Fill additional claims when they are known: `aud`, `event_name`, `ref`, `repository_id`, `repository_owner_id`, `job_workflow_ref`, `workflow`, `actor_id`.

Default `aud` is the repository owner URL, such as `https://github.com/example-org`, unless the workflow requests another audience. GitHub's AWS guide uses `sts.amazonaws.com` because the official credentials action requests that audience. The matcher uses the audience the job actually requests. If the audience cannot be determined, `aud` matching is `unknown`.

The IAM OIDC provider also has a client ID list. A token whose audience is not registered on the provider is rejected by STS even if the role trust policy omits `aud`. If the provider client IDs were not collected, audience acceptance at the provider is `unknown`.

Reusable workflows: GitHub documents that `job_workflow_ref` identifies the reusable workflow. The token is still minted in a caller repository context. A called workflow cannot grant itself more permission than the caller holds. For a reusable workflow outside the caller's organization or enterprise, GitHub requires `id-token: write` on the caller. Matching uses the caller repository's subject format and IDs, plus `job_workflow_ref` when the trust policy or a custom subject template requires it.

Job `if:` conditions that can be evaluated from collected facts remove unreachable claim sets. An `if:` expression that cannot be evaluated leaves the claim set in place and marks reachability `unknown` only when the rule needs a definite answer.

### Evaluating AWS trust policies

The role trust policy is the authorization decision for `sts:AssumeRoleWithWebIdentity`. The caller is not an AWS principal, so identity policies on the caller are not part of the assume decision. An explicit deny overrides an allow. An allow is required.

For each statement:

1. Match `Principal` or `NotPrincipal` against the GitHub OIDC provider ARN for the commercial partition in the MVP. Other partitions are out of scope and become `unknown` if encountered.
2. Match `Action` or `NotAction`. The relevant action is `sts:AssumeRoleWithWebIdentity`. `sts:TagSession` is recorded when present; it does not by itself grant assumption.
3. Evaluate `Condition` with IAM semantics.

Implemented operators for the MVP matcher:

- `StringEquals`, `StringNotEquals`, `StringEqualsIgnoreCase`, `StringNotEqualsIgnoreCase`
- `StringLike`, `StringNotLike`
- `Null`
- The `IfExists` form of those string operators

Evaluation rules, from [IAM condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html) and [multiple context keys or values](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html):

- `StringEquals` and `StringLike` are case-sensitive. `StringLike` supports `*` and `?`.
- If the condition key is absent, a positive match operator is false. A negated operator such as `StringNotEquals` or `StringNotLike` is true when the key is absent.
- `IfExists` makes the operator true when the key is absent.
- `Null` tests whether the key is absent.
- Multiple condition operators in one statement are AND.
- Multiple keys under one operator are AND.
- Multiple values for one key under a positive operator are OR.
- Multiple values for one key under a negated operator are NOR. The design's earlier "multiple values are always OR" statement was wrong for `StringNotEquals` and `StringNotLike`.
- A missing `Condition` block on an Allow statement for the GitHub OIDC principal allows any token from that issuer that the provider accepts. That is a finding, not an unknown.
- Multiple Allow statements are OR, after Deny statements are applied.
- An unknown Deny keeps the overall result `unknown` unless an understood Deny already applies.

Unsupported in the MVP matcher, and therefore `unknown` when present: `ArnLike`, `ArnEquals`, `IpAddress`, numeric and date operators, `Bool`, `ForAllValues` / `ForAnyValue`, policy variables, and any condition key the collector cannot bind to a predicted claim.

GitHub's AWS guide historically said custom OIDC claims were unavailable in AWS. Current AWS IAM documentation maps GitHub claims including `repository_id`, `repository_owner_id`, `ref`, `environment`, `job_workflow_ref`, `workflow`, `actor`, `actor_id`, and `enterprise_id` onto `token.actions.githubusercontent.com:<claim>` condition keys. `event_name` is a GitHub token claim, but it is not in the AWS STS condition-key list checked on 1 January 2027. actiontrust evaluates the documented AWS keys and treats a condition on an undocumented key as `unknown`. See:

- [IAM and AWS STS condition context keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html)
- [Actions, resources, and condition keys for AWS STS](https://docs.aws.amazon.com/service-authorization/latest/reference/list_sts.html)

AWS recommends immutable identifiers such as `repository_id` and `repository_owner_id` because names can be renamed or recycled.

### Legacy versus immutable mismatches

The matcher compares the repository's current `sub_claim_prefix` with the `sub` values in the trust policy.

| Repository format | Trust policy `sub` | Result |
| --- | --- | --- |
| Immutable | Immutable prefix with matching IDs | Continue evaluating context |
| Legacy | Legacy `owner/repo` prefix | Continue evaluating context |
| Immutable | Legacy name-based `sub` | Deny for that subject, plus a mismatch finding. Deploys from this repository will fail until the policy is updated. |
| Legacy | Immutable `sub` with IDs | Deny for that subject, plus a mismatch finding. |
| Either | Wildcard that spans repositories | Allow if the pattern matches the current prefix; also a finding if the pattern is broader than the intended repository. |

IAM `StringLike` is literal. Pattern `repo:example-org/payments-api:*` does not match `repo:example-org@1001/payments-api@2002:environment:prod`, because the immutable subject inserts `@1001` before the slash. Pattern `repo:example-org/*` likewise fails to match the immutable form. Pattern `repo:example-org*` can match both forms and is treated as a broad subject.

After 15 July 2026, a newly created repository that reuses a recycled name emits an immutable subject with a new repository ID. That token does not satisfy a leftover exact legacy `sub` for the old name. The remaining name-based risk is concentrated in repositories that still emit legacy subjects, in GHES, and in trust policies that ignore `sub` and match only `aud` or a broad wildcard.

A rename or transfer after 15 July 2026 moves the original repository onto the immutable format. Trust policies that still list the old name-based subject stop matching. That is an availability finding and a security finding if operators "fix" it by widening the policy.

### Worked example

Repository `example-org/payments-api`, IDs `1001` and `2002`, immutable prefix `repo:example-org@1001/payments-api@2002`.

Job `deploy` runs on `push` to `main`, sets `environment: prod`, and grants `id-token: write`.

Candidate `sub`:

```text
repo:example-org@1001/payments-api@2002:environment:prod
```

Trust policy allows that exact `sub` and `aud=sts.amazonaws.com`. Match is `allow`. If `prod` has no required reviewers, a later rule still reports weak environment protection on an allowed path.

If the same job is reached from `pull_request_target` and still sets `environment: prod`, the subject is still the environment subject. The trigger does not change that precedence.

If the trust policy instead allows `repo:example-org/payments-api:environment:prod`, match is `deny` for this repository's current tokens, and the mismatch rule fires.

## Unknown instead of guesses

actiontrust reports `unknown` when it cannot prove allow or deny.

Cases that become `unknown`:

- IAM operators or keys the matcher does not implement
- Conditions on claims the collector cannot predict, such as `actor` for a `workflow_dispatch` whose allowed actors are unknown
- A `pull_request_target` job with no environment, until the subject formula is verified
- Unresolved workflow expressions in `environment`, `permissions`, `role-to-assume`, job `if`, or trigger filters
- Custom `include_claim_keys` that reference claims the collector did not load
- Missing GitHub environment, ruleset, branch-protection, or default-permission data
- Missing OIDC provider client IDs when the trust policy omits `aud`
- Terraform values unknown until apply
- Permission policies that use `NotAction`, `NotResource`, or unsupported condition keys, when ranking needs a definite class
- Conflicting evidence, such as a live role that does not match the Terraform plan for the same ARN

Each unknown carries a reason code, the missing input, and the graph path. CLI and SARIF show unknowns separately from confirmed findings. `--fail-on unknown` can be added later; the default MVP gate should fail on confirmed high findings and leave unknowns visible.

Guessing is worse than an unknown here. Treating an unread environment as unprotected creates false positives that train people to ignore the tool. Treating it as protected hides the exact class of bug actiontrust exists to find.

## Rules

MVP rules, IDs provisional:

| ID | Rule | Typical severity before ranking |
| --- | --- | --- |
| AT001 | GitHub OIDC principal with missing or unconstrained `sub` | high |
| AT002 | Missing or unconstrained `aud`, or provider client IDs broader than the workflow audience | high |
| AT003 | `sub` wildcard broader than one repository, ref, or environment | high |
| AT004 | Trust references a repository that is deleted, or a name that no longer matches the live repository | high |
| AT005 | Trust uses a legacy subject while the repository emits an immutable subject, or the reverse | medium |
| AT006 | Environment subject whose environment lacks required reviewers, or allows administrator bypass, or allows self-review | high |
| AT007 | Ref subject whose branch or tag lacks rulesets or branch protection | high |
| AT008 | Untrusted trigger can reach a job with `id-token: write` that matches a role | high |
| AT009 | Role trusted by GitHub OIDC but matched by no collected workflow | low |
| AT010 | Match result is `unknown` because a condition or input is unsupported | info, unless the unknown hides a privileged role |
| AT011 | Default-branch or environment subject can be minted by `workflow_run`, `issue_comment`, `schedule`, or an unverified `pull_request_target` path | high |
| AT012 | Workflow grants `id-token: write` to jobs that are not the intended deploy path, and those jobs match a role | medium |
| AT013 | Environment was auto-created by a workflow and has no protection rules | high |
| AT014 | Trust policy uses `NotPrincipal`, `NotAction`, or a negated subject condition that widens assumption | high |
| AT015 | OIDC subject delimiter, identity wildcard, or legacy/immutable format is ambiguous | high |

AT006 treats a wait timer and a deployment-branch policy as useful controls that are not substitutes for required reviewers. A branch policy limits which refs can enter the environment. It does not stop a writer who can push to an allowed branch. Administrator bypass means an admin can skip the reviewer gate. Prevent self-review matters when the same actor can both start the job and approve it.

AT008 includes `pull_request_target`, `workflow_run`, and `issue_comment` paths that check out or execute attacker-controlled content and can request an OIDC token. GitHub documents that `pull_request` from a fork gets a read-only token and no secrets. `pull_request_target` runs in the base repository context with secrets and a privileged token.

AT011 exists because a subject pinned to `main` can still be minted by events that run on the default branch. On AWS, the documented condition keys do not include `event_name`, so the trust policy alone cannot separate those events from a push to `main`.

AT015 treats the `sub` claim as a delimited string. Hyphen is legal in GitHub owner and repository names, so a withdrawn `name-id` immutable prefix collides with a legacy name of the same spelling. Colon is the field separator, so an unencoded `:` in a context value shifts later fields. A wildcard in the owner or repository segment, including `repo:OWNER*`, can match more than one repository or both subject formats. `@` is the current name/ID delimiter because it cannot appear in those names.

Each rule returns ID, severity, description, evidence path, match result, and a fix hint.

## Permission ranking

A confirmed trust finding is ranked by what the role can do after assumption.

Inputs, in order:

1. Permissions boundary, if collected. The effective allow set is the intersection of identity policies and the boundary.
2. Attached managed policies and inline policies.
3. If live IAM is unavailable, Terraform plan policies only. Missing attachments make the rank `unknown`, except a well-known AWS managed policy whose privilege class is recorded by the parser.

Classification:

| Class | Rule of thumb |
| --- | --- |
| `admin` | `Action: *` with `Resource: *`, AdministratorAccess, IAM write that can rewrite trust or attach admin policies, or `iam:PassRole` on `*` |
| `write` | Mutating actions on data or infrastructure, such as `s3:PutObject` or `ec2:RunInstances`, without the admin cases above |
| `read` | Only Get, List, Describe, and similar read APIs |
| `unknown` | Policy document incomplete, or unsupported IAM features prevent a definite class |

`iam:PassRole` on every resource is ranked `admin` because it is a common path to a more privileged role. A narrower `PassRole` stays `write` unless the passed role is collected and is itself admin.

Ranking changes presentation and CI failure thresholds. It does not hide a confirmed trust bug on a read-only role. A wildcard `sub` on a read role is still a finding; it sorts below the same bug on an admin role.

SCPs and RCPs are out of MVP ranking unless later collected. Their absence is noted as a ranking limitation. Session policies passed at assume time are also out of MVP scope; the scanner does not observe live assume calls.

## Fix generation

Fixes are proposed diffs, never applied by the scanner.

Goals:

- Tighten `sub` and `aud` to the claim sets of the intended deploy jobs.
- Prefer the repository's current subject format.
- Add `repository_id` and `repository_owner_id` when the policy is name-based and those IDs are known.
- Preserve every currently intended allow path that the graph marked as the deploy path.
- Refuse to generate a diff when the intended path is `unknown`.
- Do not propose an `event_name` condition for AWS until that key is documented for GitHub OIDC.

Example tightening for an immutable repository whose deploy job uses `environment: prod`:

```diff
- "token.actions.githubusercontent.com:sub": "repo:example-org/payments-api:*"
+ "token.actions.githubusercontent.com:sub": "repo:example-org@1001/payments-api@2002:environment:prod"
+ "token.actions.githubusercontent.com:repository_id": "2002"
+ "token.actions.githubusercontent.com:repository_owner_id": "1001"
```

The generator emits a unified diff against the Terraform that defined the trust policy when that source is known. For live-only roles, it emits a policy JSON patch and says that Terraform source was not found.

GitHub-side fixes, such as adding required reviewers or disabling administrator bypass, are described in the finding text. The MVP generates Terraform for IAM trust, not GitHub settings patches.

A tightened environment subject still depends on environment protection. The diff does not claim the GitHub side is safe.

## CEL versus Go rules

Two implementation options:

**Go rules.** Each rule is a Go function over the graph. Table-driven tests and golden files stay in the same language as the matcher. IAM and GitHub edge cases are ordinary code. Contributors need Go, which this project already requires.

**CEL.** Rules are expressions over a declared graph schema. Custom rules are easier to add without recompiling. CEL is a poor fit for multi-step graph walks, unknown propagation, and Terraform diff generation unless those stay in Go anyway. A second language adds a dependency, a sandbox story, and a fixture format.

Recommendation: implement MVP rules in Go. Keep rule IDs, inputs, and findings schema stable so a later CEL layer can host optional custom rules. Do not put core claim matching in CEL. Matching needs IAM operator semantics and explicit unknown handling that belong in tested Go code.

Revisit CEL only if users need repo-local custom rules after the MVP.

## Tradeoffs

**Correlate both sides, accept two collectors.** The unique value is the join. The cost is more inputs, more `unknown` results, and GitHub API permission requirements for private protection settings. Offline fixture mode exists so pull requests can still run with no credentials.

**Terraform plan first, live AWS optional.** Plan JSON reviews the change before apply and works in CI without cloud credentials. Live IAM finds drift and roles created outside Terraform. Live mode needs read-only credentials and must never run on fork pull requests.

**Authoritative `sub_claim_prefix` over reconstructed subjects.** Reconstruction can drift from GitHub's template rules. The API prefix is preferred when collection is online. Offline fixtures must record the prefix explicitly.

**Unknown over optimistic matching.** More noisy output, fewer false assurances. This is the correct default for an IAM tool. The unverified `pull_request_target` subject is an instance of that rule.

**Go rules over CEL for MVP.** Faster to test, fewer moving parts, less friendly to custom rules. Custom rules can come later.

**Permission ranking is coarse.** Admin, write, read is enough to sort risk. It is not a full authorization proof. Missing SCPs can overstate privilege.

**Fix generation is conservative.** A diff that preserves the intended deploy path is more useful than a maximal lockdown that breaks production. When the intended path is unclear, actiontrust reports the finding and skips the diff.

**github.com only for immutable subjects.** GHES stays out of MVP because GitHub documents that immutable subjects are not available there.

**No token minting during scan.** Predicting claims from configuration avoids needing `id-token: write` in the scanner job. The prediction can be wrong if GitHub changes claim assembly; fixtures and the documented precedence rules are the control.

**Least privilege in actiontrust's own CI.** Pull-request CI uses `contents: read`, SHA-pinned actions, and no cloud credentials. Scorecard runs only on the default branch and needs `security-events: write` to upload SARIF plus `id-token: write` to publish results. That exception is limited to the Scorecard job.

## Open questions for review

1. Should a confirmed high finding fail CI by default, with unknowns as warnings?
2. Is Administration-level GitHub read access acceptable for branch protection, or should rulesets plus environments be the default evidence?
3. Should name-based trust on a repository that still emits legacy subjects be a finding even when the `sub` is otherwise exact, recommending ID conditions?
4. How should organization-wide OIDC opt-in interact with a repository that sets `use_immutable_subject` differently?
5. What `sub` does GitHub mint for a `pull_request_target` job that has no environment? The OIDC reference does not say, and two GitHub pages disagree about `GITHUB_REF`.
6. Is GCP WIF still the right fifth-week stretch, or should the immutable-subject migration helper come first?

## Milestone plan

- W1: this design, threat model, data model, fixtures, Terraform plan parser
- W2: GitHub collector, claim matching, core rules, tests
- W3: SARIF and JSON, permission ranking, fix generation
- W4: GitHub Action, demo repository, read-only AWS collector, signed v0.1
- W5: GCP WIF or immutable-subject migration helper, demo script, blog draft
- W6: polish

The offline scan, live IAM collector, GitHub Action, GCP WIF checks, and immutable-subject transition helper are in the stacked pull requests. A tagged v0.1.0 release is a manual step after merge.
