# Security Policy

## Status

actiontrust is a pre-release portfolio project. There is no supported production release yet.

## Reporting a vulnerability

Please report suspected vulnerabilities privately. Do not open a public GitHub issue for a security report.

Use GitHub private vulnerability reporting on this repository when it is enabled:

https://github.com/jakekiernan/actiontrust/security/advisories/new

If private reporting is unavailable, contact the maintainer through the GitHub profile for [jakekiernan](https://github.com/jakekiernan) and include:

- A description of the issue and its impact
- Steps to reproduce with synthetic data only
- Affected commit or version, if known

Please do not include real account IDs, tokens, customer data, or employer material.

## Scope notes for later releases

When scanning is implemented, treat these as security-sensitive:

- GitHub tokens and AWS credentials used for collection
- SARIF, JSON, and CLI output that may describe live IAM roles
- GitHub Actions workflows that run actiontrust in CI

Fork pull requests must run offline against fixtures and must not receive repository secrets or cloud credentials.
