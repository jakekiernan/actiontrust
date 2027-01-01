# actiontrust threat model

This model covers the systems actiontrust analyzes and the threats to actiontrust itself. Examples use synthetic identifiers only.

## System under analysis

A GitHub Actions job with `id-token: write` can request an OIDC token from `https://token.actions.githubusercontent.com` and call `sts:AssumeRoleWithWebIdentity` on an AWS role whose trust policy accepts that token's claims. After assumption, the job holds the role's AWS permissions for a short session.

Trust is the join of:

- Cloud IAM: who may assume the role, under which claim conditions, and what the role can do
- GitHub: who can cause a matching token to be minted

A scan that reads only one side misses the join.

The assume decision is the role trust policy plus the IAM OIDC provider's registered client IDs. The caller's identity policies are not evaluated, because the caller is not an AWS principal. An explicit deny in the trust policy overrides an allow.

## Assets

| Asset | Why it matters |
| --- | --- |
| Cloud role sessions | Temporary AWS credentials with the role's permissions |
| IAM trust policies | The cloud-side allow list for GitHub tokens |
| IAM OIDC provider client IDs | Audiences STS will accept for that issuer |
| IAM permission policies | The blast radius after assumption |
| GitHub OIDC tokens | Bearer identity for the job |
| Repository, environment, and branch protections | Controls on who can mint a matching token |
| Environment secrets and deployment gates | Often colocated with the same jobs that assume cloud roles |
| actiontrust GitHub tokens and AWS read credentials | Scanner credentials, later milestones |
| actiontrust release artifacts | CLI binaries, images, and the GitHub Action |
| Scan reports | Can describe privileged roles and trust conditions |

## Trust boundaries

```mermaid
flowchart TB
  subgraph untrusted [Untrusted]
    Fork[Fork pull request author]
    Internet[Unauthenticated GitHub user]
  end

  subgraph github [GitHub control plane]
    WF[Workflows and triggers]
    Env[Environments and rulesets]
    OIDC[OIDC issuer]
  end

  subgraph aws [AWS account]
    Provider[OIDC provider client IDs]
    Trust[Role trust policy]
    Perms[Role permission policies]
  end

  subgraph scanner [actiontrust runtime]
    CLI[CLI or Action]
    Creds[Optional read tokens]
    Out[Reports]
  end

  Fork --> WF
  Internet --> Fork
  WF --> OIDC
  Env --> WF
  OIDC --> Provider
  Provider --> Trust
  Trust --> Perms
  CLI --> WF
  CLI --> Env
  CLI --> Trust
  Creds --> CLI
  CLI --> Out
```

Boundaries:

1. Fork or untrusted contributor versus base repository workflow context
2. Same-repository `pull_request` versus fork `pull_request`
3. GitHub OIDC issuer versus AWS STS and the IAM OIDC provider
4. IAM trust policy versus IAM permission policy
5. actiontrust process versus caller credentials
6. Pull-request CI versus default-branch or scheduled CI
7. actiontrust source and release pipeline versus consumers of binaries and the Action

## Attacker profiles

### Malicious fork pull request author

Can open a pull request from a fork of a public repository. On `pull_request`, GitHub documents a read-only `GITHUB_TOKEN` and no secrets. `id-token` has no read level, so a fork `pull_request` job does not receive `id-token: write` unless the repository sends write tokens to fork pull requests. The attacker wins if a trusted trigger such as `pull_request_target` or `workflow_run` checks out and executes fork content, or if a trust policy accepts tokens the attacker can mint from a repository they control.

### Same-repository pull request author with write access

A collaborator can open a pull request from a branch in the same repository. That run is not a fork run. If the workflow grants `id-token: write` and the trust policy accepts the resulting subject, the collaborator can assume the role without merging, unless environment reviewers or branch rules stop the job.

### Compromised maintainer or stolen write token

Already has write access. Branch protection and environment reviewers are the remaining GitHub controls. If those controls are absent, or administrators can bypass them, the attacker can change a workflow, push to the trusted branch, or approve their own path to `id-token: write`.

### Repository rename, transfer, or name-squatting actor

GitHub names are mutable. A trust policy that keys only on `repo:example-org/payments-api:...` is bound to a name. After 15 July 2026, new repositories and repositories renamed or transferred after that date emit immutable subjects that include owner and repository IDs. See [OpenID Connect reference](https://docs.github.com/en/actions/reference/security/oidc).

Relevant cases:

- A repository that still emits legacy subjects is renamed or deleted, and the old name is later reused.
- A transfer changes owner name and owner ID. A policy prepared for the old owner stops matching, which can tempt operators to widen trust.
- A policy that matches only `aud` equal to the owner URL accepts tokens from any repository under that owner, including a newly created attacker-controlled repository if the attacker can create one there.

A newly created repository that reuses a recycled name after 15 July 2026 emits an immutable subject with a new repository ID, so it does not satisfy a leftover exact legacy `sub`. The leftover exposure is repositories that still emit legacy subjects, GHES, missing `sub` checks, and broad wildcards.

### Workflow injection attacker

Does not need to assume the role from their own repository. They inject commands into a workflow that already has `id-token: write`, through untrusted `github.event` input, a poisoned artifact, or a reusable workflow reference.

### Default-branch event attacker

`workflow_run`, `issue_comment`, and `schedule` run on the default branch. If a job has no environment, the OIDC subject follows the ref rules for non-`pull_request` events. A trust policy pinned only to `repo:example-org/payments-api:ref:refs/heads/main` can therefore accept a token from those events. AWS's documented GitHub condition keys do not include `event_name`, so the cloud policy cannot separate those events from a push to `main` by `event_name` alone.

`pull_request_target` is a separate case. GitHub's OIDC reference documents the `:pull_request` subject for the `pull_request` event and does not publish the `pull_request_target` subject formula. If the job sets an environment, the subject is the environment subject regardless of trigger. If the job sets no environment, actiontrust treats the subject as `unknown` until that formula is verified.

### Malicious or compromised GitHub Action publisher

A workflow step can request the OIDC token if the job has `id-token: write`. An unpinned or compromised action in that job can exfiltrate the token or the AWS session.

### Attacker against actiontrust

Wants scanner credentials, wants to poison reports, or wants to ship a malicious actiontrust release. Covered in [Threats to actiontrust itself](#threats-to-actiontrust-itself).

## Misconfigurations mapped to attack paths

| Misconfiguration | Attack path | Why GitHub-only or cloud-only tools miss it |
| --- | --- | --- |
| Missing `sub` condition on a GitHub OIDC principal | Any repository that can obtain a token for an accepted audience can try to assume the role. | Cloud scanners see the missing `sub`. They do not show which of the victim's workflows can mint a token, or what the role can do. |
| Missing or loose `aud`, or provider client IDs that accept extra audiences | A token requested for another audience may still be accepted if the provider lists that client ID and the trust policy does not pin `aud`. | Needs the workflow audience, the provider client ID list, and the IAM condition. |
| `sub` wildcard such as `repo:example-org/payments-api:*` | Any branch, tag, pull request, or environment in that repository can assume the role. | Cloud scanners see the wildcard. Workflow tools see triggers. The join shows a docs-build job on `pull_request` can assume a deploy role. |
| Org-wide `aud` with no repository pin | Any workflow in `example-org` that can mint a token with that audience can assume the role. | Looks like a normal GitHub AWS setup if reviewers only check that OIDC is enabled. |
| Legacy name-based `sub` on a repository that still emits legacy subjects | Name recycle, rename, or transfer can desynchronize identity from the policy. | Requires current repository identity, IDs, and subject format. |
| Immutable repository with leftover legacy `sub` | Current deploys fail. Operators may widen the policy to `*` to restore deploys. | Needs both the live `sub_claim_prefix` and the IAM policy. |
| Environment `sub` with no required reviewers | Anyone who can run a job targeting `prod` can mint `...:environment:prod` and assume the role. | IAM looks correctly pinned to `prod`. GitHub environment protection is the missing control. |
| Environment allows administrator bypass or self-review | An admin, or the actor who started the job, can satisfy the reviewer gate. | The environment looks protected in a shallow API read. |
| Environment auto-created by a workflow | GitHub creates the named environment with no protection rules. The next run can mint the environment subject immediately. | Workflow tools see `environment: prod`. Cloud tools see a matching subject. Neither sees that the environment has no gate. |
| Wait timer or deployment-branch policy treated as a reviewer substitute | A writer who can push to an allowed branch can still mint the environment subject after the timer. | The environment has "some" protection, but not a human approval gate. |
| Ref `sub` for `main` with no ruleset or branch protection | Anyone who can push to `main` can mint the trusted subject. | Same join: cloud pin plus missing GitHub protection. |
| Ref `sub` for `main` while `workflow_run`, `issue_comment`, or `schedule` can request a token | Those events run on the default branch. A job with no environment can present the same branch subject as a push to `main`. | Cloud tools see a branch pin. Workflow tools see the trigger. The join shows the unintended event can assume the role. |
| `pull_request_target` job with `environment: prod` and `id-token: write` | Environment precedence makes the subject `...:environment:prod` even though the trigger is a pull request. If the workflow also executes fork content, the attacker obtains the prod role. | IAM looks pinned to `prod`. The trigger and environment combination is the bug. |
| `pull_request_target` job with no environment | Subject shape is not explicitly documented. Guessing either `:pull_request` or the base-branch ref can hide a real path. | actiontrust records `unknown` until the formula is verified. |
| Job-level `permissions` omitted while the workflow grants `id-token: write` | Every job inherits the workflow grant, including jobs that only build or comment. | Needs effective permission resolution. A job-level block replaces the workflow block; it does not merge. |
| Same-repository pull request with `id-token: write` | A collaborator edits the workflow on a branch and opens a pull request. The run is not a fork run, so fork restrictions do not apply. | Fork-focused reviews miss the same-repo path. |
| Role trusted by GitHub OIDC but used by no collected workflow | Leftover trust remains assumable if any matching token can still be minted. | Cloud scanners can list the role. Correlation shows it is orphaned relative to current workflows. |
| Trust policy matches, role is admin or can `iam:PassRole` broadly | Same GitHub weakness, larger blast radius. | Ranking needs permission policies, which pure workflow scanners do not read. |
| Negated subject condition such as `StringNotLike` | A deny or allow can widen because negated operators succeed when the key is absent, and multiple values combine with NOR. | A matcher that treats every multi-value condition as OR will mis-evaluate the policy. |
| Unsupported IAM condition | Scanner cannot prove allow or deny. | Guessing allow or deny would hide or invent an attack path. actiontrust records `unknown`. |

### Example path

1. Role `arn:aws:iam::123456789012:role/payments-deploy` trusts `repo:example-org@1001/payments-api@2002:environment:prod` and has admin permissions.
2. Environment `prod` has no required reviewers and allows administrator bypass.
3. Workflow `release.yml` triggers on `pull_request_target`, checks out the pull request head, and runs a job with `environment: prod` and `id-token: write`.
4. A fork author opens a pull request that changes the checked-out script.
5. The job runs in the base repository context. Because the job names an environment, the token subject is the `prod` environment subject, not a branch subject.
6. The token matches the trust policy, the job assumes the admin role, and the attacker uses those credentials.

Each step is ordinary configuration. The finding exists only when the graph connects them.

A second path does not need an environment:

1. Role trust allows `repo:example-org/payments-api:ref:refs/heads/main`.
2. Workflow `notify.yml` triggers on `workflow_run`, grants `id-token: write`, and does not set an environment.
3. `workflow_run` executes on the default branch. The job can mint a token whose `ref` is `refs/heads/main`.
4. If that workflow also downloads and runs an artifact from a fork's `pull_request` run, untrusted content executes with a token the `main` trust policy accepts.

## GitHub subject-format notes that affect threats

Sources: [OIDC reference](https://docs.github.com/en/actions/reference/security/oidc), [changelog](https://blog.github.com/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/), [AWS OIDC guide](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws), [events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows), [variables reference](https://docs.github.com/en/actions/reference/workflows-and-actions/variables).

- Legacy `sub` uses owner and repository names.
- Immutable `sub` uses `owner@owner-id/repo@repo-id`.
- Repositories created after 15 July 2026 use the immutable format.
- Renames and transfers after that date also move to the immutable format.
- Older repositories keep the legacy format unless they opt in.
- Environment subjects take precedence over trigger-specific subjects.
- The `:pull_request` subject is documented for the `pull_request` event.
- `pull_request_target` `GITHUB_REF` is described as the default branch in the events table and as the base branch in the variables reference. The OIDC subject formula for that event is not stated in the OIDC reference.
- AWS can condition on documented claims such as `repository_id` and `repository_owner_id`. `event_name` is present in the GitHub token and absent from the AWS STS GitHub condition-key list checked for this design.

actiontrust must collect the live subject prefix. Inferring format from repository age alone misses opt-in and misses rename or transfer.

## Threats to actiontrust itself

actiontrust will run in CI, read GitHub configuration, optionally read AWS IAM, and later publish binaries and a GitHub Action. Those are high-value positions.

### Running in CI

Threats:

- A workflow with broad `permissions:` lets a compromised action or injected step use `GITHUB_TOKEN` beyond checkout.
- `pull_request_target` on the actiontrust repository could expose secrets to fork pull requests.
- Caching or artifact handling could mix untrusted pull request output with a later privileged job.

Controls:

- Pull-request CI uses `permissions: contents: read` at workflow and job level.
- Triggers are `push` to `main` and `pull_request`, not `pull_request_target`.
- Actions are pinned by full commit SHA.
- `actions/checkout` sets `persist-credentials: false`.
- Scorecard runs only on the default branch. Its job needs `security-events: write` and `id-token: write`. It does not run on pull requests.
- Later SARIF upload for actiontrust's own findings, if added, gets its own job with the minimum extra permission and does not run on fork pull requests with write tokens.

### Handling tokens

Threats:

- A GitHub token with Administration or write scopes is stolen from logs, fixtures, or a pull request workflow.
- The token is sent to a non-GitHub host.
- Scan output includes the token.
- A hostile workflow file or Terraform plan exhausts memory or CPU during collection.

Controls:

- Read-only fine-grained permissions: contents, metadata, actions, environments, and rulesets as needed. Administration only if classic branch protection cannot be read any other way.
- Tokens come from the environment or GitHub Actions OIDC to a GitHub App, never from committed files.
- Collectors redact authorization headers in errors.
- Collectors enforce input size limits and do not follow redirects to unexpected hosts. Terraform plan JSON is capped at 64 MiB by default (`collect.WithMaxPlanBytes` overrides it). Oversized input is rejected, not truncated.
- Fixtures contain no real tokens.
- The CLI refuses to print raw tokens.

### Read-only AWS credentials

Threats:

- The scanner role can write IAM or assume deployment roles.
- Fork pull requests receive AWS keys.
- The scanner role's trust policy is itself wildcarded to GitHub OIDC.

Controls:

- Scanner role permissions are list and get on IAM only.
- No `sts:AssumeRole` on scanned deployment roles.
- No IAM write, no `iam:PassRole`.
- Credentials appear only on trusted events: default branch, tag, or manual dispatch in a protected environment.
- The scanner role trust policy pins audience, subject, and repository IDs, and follows the same rules actiontrust reports on.
- Prefer GitHub OIDC into the scanner role over long-lived access keys.

### Fork pull requests get no credentials

Threats:

- A fork pull request changes the workflow or Makefile and exfiltrates `GITHUB_TOKEN`, a PAT, or AWS keys.
- A later workflow consumes attacker-controlled artifacts from the fork run.

Controls:

- Fork pull request jobs run tests and, later, `make demo` offline.
- No repository secrets, no AWS credentials, no write `GITHUB_TOKEN`.
- Do not use `pull_request_target` to "make the scanner work" on forks.
- Treat artifacts from fork workflows as untrusted data.

This matches GitHub's documented `pull_request` restrictions and the project's release plan: fork PRs offline-only with no credentials.

### Supply chain of actiontrust releases

Threats:

- A mutable Action tag or container tag is moved to a malicious commit.
- Release binaries are replaced.
- The build pipeline is poisoned.
- Consumers run `curl | sh` against an unsigned artifact.

Current and planned controls:

- CI actions pinned by full commit SHA
- Dependabot updates for GitHub Actions and Go modules
- `govulncheck` in CI
- OpenSSF Scorecard on the default branch
- Later: GoReleaser, keyless cosign, Syft SBOM, GitHub artifact attestations and SLSA provenance, GHCR image pinned by digest, a GitHub Action that runs a pinned release

CI actions are pinned by commit SHA, and pull-request workflow permissions are read-only. Signed releases are still future work.

### Report and fix integrity

Threats:

- A finding is dropped because matching guessed `deny`.
- A generated Terraform diff widens trust or breaks the deploy path and is applied blindly.
- SARIF paths point at the wrong file and hide the workflow that mints the token.

Controls:

- `unknown` stays visible.
- Diffs are proposals. The tool does not apply them.
- Diff generation refuses to run when the intended deploy path is unknown.
- Reports include the graph path: workflow, job, claim set, role.

### Dependency and toolchain risk

Threats:

- A compromised Go module or GitHub Action in actiontrust's own build.

Controls:

- Direct dependencies stay small. Workflow YAML uses `gopkg.in/yaml.v3`.
- `govulncheck` against the standard library and any future modules.
- SHA-pinned Actions.
- Dependabot for Actions and Go modules.

## Residual risk

- Incomplete GitHub API permissions produce unknowns, not a clean bill of health.
- Coarse permission ranking can overstate privilege when SCPs deny the dangerous actions.
- Claim prediction can drift if GitHub changes subject assembly. The live `sub_claim_prefix` and fixture tests for both formats are the detection control.
- The `pull_request_target` subject formula remains unverified in GitHub's OIDC reference. Until it is verified, those jobs stay `unknown` when they have no environment.
- A required reviewer can approve a malicious change. actiontrust reports the absence of a gate; it does not model reviewer judgment.
- A compromised maintainer who can change both the workflow and the trust policy in one reviewed change can still introduce a path. actiontrust makes that path visible at review time; it does not replace review.
- GHES is out of scope. GCP checks cover Terraform WIF configuration, not live GCP IAM collection.
- Scorecard and license badges reflect the default branch after merge. They are not evidence about an unmerged pull request.

## Review questions

1. Which GitHub token permissions are acceptable for private-repository scans?
2. Should unknown findings fail a required check?
3. Is a dedicated read-only scanner role required in the first live AWS release, or can users attach a documented policy to an existing audit role?
4. Should milestone 1 include a one-time live claim dump, on a synthetic repository, to settle the `pull_request_target` subject formula before the matcher ships?
