# actiontrust design

Milestone 0. This document is the review artifact for architecture, claim matching, and explicit tradeoffs. Implementation of collectors and rules starts only after this review.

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

looks scoped to `prod`. If the `prod` environment has no required reviewers, no deployment-branch policy, and a workflow on `pull_request_target` can reach a job with `id-token: write`, an untrusted change can still obtain the role.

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
- Supporting every cloud in the MVP. AWS is first. GCP Workload Identity Federation is later.
- Full IAM policy simulation, including every SCP, permission boundary, and session-policy interaction, in the first release.
- GitHub Enterprise Server. Immutable subject claims are documented as unavailable on GHES.
- Executing untrusted workflow code or requesting live OIDC tokens during a scan.
- Using employer, customer, or production data in fixtures or examples.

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
4. Permission ranking lifts or lowers severity using the role's identity policies.
5. Report writers render findings. Fix generation proposes a Terraform diff only when the intended deploy path is known.

The CLI in `cmd/actiontrust` wires these packages. Milestone 0 only compiles the boundaries.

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

## Data model

The graph is a directed correlation model, not a general cloud inventory.

### Nodes

| Node | Identity | Key fields |
| --- | --- | --- |
| `Repository` | `owner/name` plus numeric `repository_id` and `repository_owner_id` | visibility, default branch, OIDC `sub_claim_prefix`, `use_immutable_subject`, custom `include_claim_keys` |
| `Workflow` | repository + path | triggers, workflow-level `permissions` |
| `Job` | workflow + job ID | `permissions`, `environment`, reusable workflow ref, `needs` |
| `Environment` | repository + name | required reviewers, wait timer, deployment branch policy, protection rules |
| `RefProtection` | repository + ref pattern | rulesets and classic branch protection: required reviews, status checks, restrict pushes |
| `ClaimSet` | job + trigger + ref or environment | predicted `sub`, `aud`, `repository_id`, `repository_owner_id`, `ref`, `environment`, `job_workflow_ref`, subject format |
| `OIDCProvider` | issuer URL | `https://token.actions.githubusercontent.com` |
| `CloudRole` | AWS role ARN | trust policy statements |
| `PermissionSet` | role ARN | attached managed policies, inline policies, permission boundary ARN if known |
| `Finding` | rule ID + graph path | severity, rank, evidence, unknown reasons, fix hint |

### Edges

- `Repository` contains `Workflow`, `Environment`, and `RefProtection`.
- `Workflow` contains `Job`.
- `Job` may target `Environment`.
- `Job` emits one or more `ClaimSet` nodes.
- `ClaimSet` matches `CloudRole` with result `allow`, `deny`, or `unknown`.
- `CloudRole` has `PermissionSet`.
- `Finding` cites the path that justified it.

### Match result

```text
allow    every evaluated condition is understood and satisfied
deny     at least one understood condition is unsatisfied
unknown  a condition, claim, or required GitHub fact cannot be evaluated
```

`unknown` is a first-class result. Downstream rules may still report a separate finding about missing evidence. They must not convert `unknown` into `allow` to "be safe" or into `deny` to "reduce noise".

### Subject format

```text
legacy:     repo:OWNER/REPO:CONTEXT
immutable:  repo:OWNER@OWNER-ID/REPO@REPO-ID:CONTEXT
```

`CONTEXT` is one of `environment:NAME`, `pull_request`, `ref:refs/heads/BRANCH`, or `ref:refs/tags/TAG`, following GitHub's documented precedence: environment if the job references one, otherwise `pull_request` for that event, otherwise the git ref. Colons inside metadata values are encoded as `%3A`.

Custom subject templates replace this default. When `include_claim_keys` is present, the graph builds `sub` from those keys. For repositories on the immutable format, GitHub documents that owner and repository IDs remain in the `repo` segment even when claims are customized.

## Collectors

### Terraform plan JSON

Primary AWS input for pull-request review. Parse planned `aws_iam_role` resources for `assume_role_policy`, managed policy attachments, and inline policies. Prefer the planned values over state so a PR can be evaluated before apply.

Limitations that become `unknown` or partial inventory:

- Trust policies computed at apply time from unknown values
- Policies attached outside the plan
- Permission boundaries or SCPs not present in the plan

### Read-only live AWS IAM

Optional. Intended actions are list and get only, for example `iam:ListRoles`, `iam:GetRole`, `iam:ListAttachedRolePolicies`, `iam:GetPolicy`, `iam:GetPolicyVersion`, `iam:ListRolePolicies`, `iam:GetRolePolicy`, and `iam:ListOpenIDConnectProviders`. The collector never calls `sts:AssumeRole` on scanned deployment roles and never writes IAM.

Live collection is for default-branch or scheduled scans. Fork pull requests do not receive AWS credentials.

### GitHub

From a local checkout: workflow YAML under `.github/workflows`.

From the API, read-only:

- Repository metadata, including numeric IDs
- `GET /repos/{owner}/{repo}/actions/oidc/customization/sub` for `use_default`, `include_claim_keys`, `use_immutable_subject`, and `sub_claim_prefix`
- Environments, deployment branch policies, and protection rules
- Rulesets and classic branch protection
- Organization OIDC customization when the token can read it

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

The changelog states that a preview endpoint shows the subject prefix. The live repository customization response includes `sub_claim_prefix`, which actiontrust will treat as the authoritative prefix.

Immutable subjects are not available on GitHub Enterprise Server.

### Building candidate claim sets

For each job that can receive `id-token: write`:

1. Resolve effective permissions from job, then workflow, then repository default. If the default cannot be collected, permission reachability is `unknown`.
2. Resolve subject format from `sub_claim_prefix` when available. Otherwise use collected IDs and `use_immutable_subject`. If the format cannot be determined, matching against `sub` is `unknown`.
3. Enumerate triggers that can start the workflow.
4. If the job sets `environment`, emit environment subjects for each environment name the job can use. If the environment name is an expression that cannot be resolved, emit `unknown`.
5. If the job has no environment and the trigger is `pull_request`, emit the `pull_request` subject.
6. Otherwise emit ref subjects for refs the trigger and branch filters can select. Unresolved filters widen the candidate set only when the widening is explicit; otherwise `unknown`.
7. Fill additional claims AWS can condition on when they are known: `aud`, `repository_id`, `repository_owner_id`, `ref`, `environment`, `job_workflow_ref`, `workflow`, `actor_id`.

Default `aud` for GitHub's AWS guide is `sts.amazonaws.com` when using the official credentials action. A workflow can request a custom audience. If the audience cannot be determined, `aud` matching is `unknown`.

Reusable workflows: GitHub documents that `job_workflow_ref` identifies the reusable workflow. The token is still minted in a repository context. Matching uses the caller repository's subject format and IDs, plus `job_workflow_ref` when the trust policy or a custom subject template requires it.

### Evaluating AWS trust policies

For each `Allow` statement whose principal is the GitHub OIDC provider:

1. Confirm `Action` includes `sts:AssumeRoleWithWebIdentity` or `sts:*`.
2. Evaluate `Condition` with IAM semantics for the operators actiontrust implements: `StringEquals`, `StringNotEquals`, `StringEqualsIgnoreCase`, `StringLike`, `StringNotLike`, and `Null` for absent claims.
3. A missing `Condition` block on a GitHub OIDC principal is an allow for any token from that issuer that the provider accepts. That is a finding, not an unknown.
4. Multiple values for one key are OR. Multiple keys are AND. Multiple statements are OR.
5. `Deny` statements are evaluated the same way. An unknown deny stays unknown.

GitHub's AWS guide historically said custom OIDC claims were unavailable in AWS. Current AWS IAM documentation maps GitHub claims including `repository_id`, `repository_owner_id`, `ref`, `environment`, `job_workflow_ref`, `workflow`, `actor`, `actor_id`, and `enterprise_id` onto `token.actions.githubusercontent.com:<claim>` condition keys. actiontrust will evaluate those keys when they appear. See:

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

After 15 July 2026, a newly created repository that reuses a recycled name emits an immutable subject with a new repository ID. That token does not satisfy a leftover legacy `sub` for the old name. The remaining name-based risk is concentrated in repositories that still emit legacy subjects, in GHES, and in trust policies that ignore `sub` and match only `aud` or a broad wildcard.

A rename or transfer after 15 July 2026 moves the original repository onto the immutable format. Trust policies that still list the old name-based subject stop matching. That is an availability finding and a security finding if operators "fix" it by widening the policy.

### Worked example

Repository `example-org/payments-api`, IDs `1001` and `2002`, immutable prefix `repo:example-org@1001/payments-api@2002`.

Job `deploy` runs on `push` to `main`, sets `environment: prod`, and grants `id-token: write`.

Candidate `sub`:

```text
repo:example-org@1001/payments-api@2002:environment:prod
```

Trust policy allows that exact `sub` and `aud=sts.amazonaws.com`. Match is `allow`. If `prod` has no required reviewers, a later rule still reports weak environment protection on an allowed path.

If the trust policy instead allows `repo:example-org/payments-api:environment:prod`, match is `deny` for this repository's current tokens, and the mismatch rule fires.

## Unknown instead of guesses

actiontrust reports `unknown` when it cannot prove allow or deny.

Cases that become `unknown`:

- IAM operators or keys the matcher does not implement, including `ArnLike`, `IpAddress`, `Date*` , `ForAllValues`/`ForAnyValue` set operators, and policy variables
- Conditions on claims the collector cannot predict, such as `actor` for a `workflow_dispatch` whose allowed actors are unknown
- Unresolved workflow expressions in `environment`, `permissions`, `role-to-assume`, or trigger filters
- Custom `include_claim_keys` that reference claims the collector did not load
- Missing GitHub environment, ruleset, or branch-protection data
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
| AT002 | Missing or unconstrained `aud` | high |
| AT003 | `sub` wildcard broader than one repository, ref, or environment | high |
| AT004 | Trust references a repository that is deleted, or a name that no longer matches the live repository | high |
| AT005 | Trust uses a legacy subject while the repository emits an immutable subject, or the reverse | medium |
| AT006 | Environment subject with no required reviewers and no equivalent protection | high |
| AT007 | Ref subject whose branch or tag lacks rulesets or branch protection | high |
| AT008 | Untrusted trigger can reach a job with `id-token: write` that matches a role | high |
| AT009 | Role trusted by GitHub OIDC but matched by no collected workflow | low |
| AT010 | Match result is `unknown` because a condition or input is unsupported | info, unless the unknown hides a privileged role |

AT008 includes `pull_request_target`, `workflow_run`, and `issue_comment` paths that can execute attacker-controlled workflow content or reach a privileged job. GitHub documents that `pull_request` from a fork gets a read-only token and no secrets. `pull_request_target` runs in the base repository context with secrets and a privileged token. See [Securely using pull_request_target](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target).

Each rule returns ID, severity, description, evidence path, and a fix hint.

## Permission ranking

A confirmed trust finding is ranked by what the role can do after assumption.

Inputs, in order:

1. Permissions boundary, if collected. The effective allow set is the intersection of identity policies and the boundary.
2. Attached managed policies and inline policies.
3. If live IAM is unavailable, Terraform plan policies only. Missing attachments make the rank `unknown`.

Classification:

| Class | Rule of thumb |
| --- | --- |
| `admin` | `Action: *` with `Resource: *`, AdministratorAccess, or IAM write that can rewrite trust or attach admin policies |
| `write` | Mutating actions on data or infrastructure, such as `s3:PutObject`, `ec2:RunInstances`, `iam:PassRole` without full admin |
| `read` | Only Get, List, Describe, and similar read APIs |
| `unknown` | Policy document incomplete, or unsupported IAM features prevent a definite class |

Ranking changes presentation and CI failure thresholds. It does not hide a confirmed trust bug on a read-only role. A wildcard `sub` on a read role is still a finding; it sorts below the same bug on an admin role.

SCPs and RCPs are out of MVP ranking unless later collected. Their absence is noted as a ranking limitation.

## Fix generation

Fixes are proposed diffs, never applied by the scanner.

Goals:

- Tighten `sub` and `aud` to the claim sets of the intended deploy jobs.
- Prefer the repository's current subject format.
- Add `repository_id` and `repository_owner_id` when the policy is name-based and those IDs are known.
- Preserve every currently intended allow path that the graph marked as the deploy path.
- Refuse to generate a diff when the intended path is `unknown`.

Example tightening for an immutable repository whose deploy job uses `environment: prod`:

```diff
- "token.actions.githubusercontent.com:sub": "repo:example-org/payments-api:*"
+ "token.actions.githubusercontent.com:sub": "repo:example-org@1001/payments-api@2002:environment:prod"
+ "token.actions.githubusercontent.com:repository_id": "2002"
+ "token.actions.githubusercontent.com:repository_owner_id": "1001"
```

The generator emits a unified diff against the Terraform that defined the trust policy when that source is known. For live-only roles, it emits a policy JSON patch and says that Terraform source was not found.

GitHub-side fixes, such as adding required reviewers, are described in the finding text. The MVP generates Terraform for IAM trust, not GitHub settings patches.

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

**Unknown over optimistic matching.** More noisy output, fewer false assurances. This is the correct default for an IAM tool.

**Go rules over CEL for MVP.** Faster to test, fewer moving parts, less friendly to custom rules. Custom rules can come later.

**Permission ranking is coarse.** Admin, write, read is enough to sort risk. It is not a full authorization proof. Missing SCPs can overstate privilege.

**Fix generation is conservative.** A diff that preserves the intended deploy path is more useful than a maximal lockdown that breaks production. When the intended path is unclear, actiontrust reports the finding and skips the diff.

**github.com only for immutable subjects.** GHES stays out of MVP because GitHub documents that immutable subjects are not available there.

**No token minting during scan.** Predicting claims from configuration avoids needing `id-token: write` in the scanner job. The prediction can be wrong if GitHub changes claim assembly; fixtures and the documented precedence rules are the control.

**Least privilege in actiontrust's own CI.** Milestone 0 CI uses `contents: read`, SHA-pinned actions, and no cloud credentials. Later live collectors must keep that split: offline on pull requests, credentials only on trusted events.

## Open questions for review

1. Should a confirmed high finding fail CI by default, with unknowns as warnings?
2. Is Administration-level GitHub read access acceptable for branch protection, or should rulesets plus environments be the default evidence?
3. Should name-based trust on a repository that still emits legacy subjects be a finding even when the `sub` is otherwise exact, recommending ID conditions?
4. How should organization-wide OIDC opt-in interact with a repository that sets `use_immutable_subject` differently?
5. Is GCP WIF still the right fifth-week stretch, or should the immutable-subject migration helper come first?

## Milestone plan

- W1: this design, threat model, data model, fixtures, Terraform plan parser
- W2: GitHub collector, claim matching, core rules, tests
- W3: SARIF and JSON, permission ranking, fix generation
- W4: GitHub Action, demo repository, read-only AWS collector, signed v0.1
- W5: GCP WIF or immutable-subject migration helper, demo script, blog draft
- W6: polish

Milestone 0 stops at design, threat model, and a compiling skeleton.
