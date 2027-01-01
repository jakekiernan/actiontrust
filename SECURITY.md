# Security Policy

## Status

actiontrust is a pre-release project. There is no supported production release yet. Milestone 0 ships design documents and a CLI stub; it does not scan live accounts.

## Reporting a vulnerability

Please report suspected vulnerabilities privately. Do not open a public GitHub issue for a security report.

Use GitHub private vulnerability reporting when it is enabled for this repository:

https://github.com/jakekiernan/actiontrust/security/advisories/new

If that page is unavailable, open a minimal public issue asking for a private contact channel. Do not include exploit details, tokens, account IDs, or customer data in that issue.

A useful private report includes:

- A description of the issue and its impact
- Steps to reproduce with synthetic data only
- Affected commit or version, if known

## Scope notes for later releases

When scanning is implemented, treat these as security-sensitive:

- GitHub tokens and AWS credentials used for collection
- SARIF, JSON, and CLI output that may describe live IAM roles
- GitHub Actions workflows that run actiontrust in CI
- Untrusted workflow files and Terraform plans, which must be size-limited and parsed as data

Fork pull requests must run offline against fixtures and must not receive repository secrets or cloud credentials.

## Supported versions

No released version is supported yet. Security fixes will land on the default branch until the first tagged release.
