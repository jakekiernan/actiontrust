# Verify a release

These commands check a published GitHub release. They do not install anything from an unsigned URL.

v0.1.0 was published by running the release workflow from `main` against the existing tag. Keyless signatures therefore use the workflow ref as the certificate identity:

`https://github.com/jakekiernan/actiontrust/.github/workflows/release.yml@refs/heads/main`

with OIDC issuer `https://token.actions.githubusercontent.com`. A tag-push release would use `@refs/tags/vX.Y.Z` instead. The regexp below matches either form.

```bash
# Checksums and cosign keyless signatures
gh release download v0.1.0 --repo jakekiernan/actiontrust
cosign verify-blob \
  --certificate-identity-regexp '^https://github.com/jakekiernan/actiontrust/\.github/workflows/release\.yml@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --signature checksums.txt.sig \
  --certificate checksums.txt.pem \
  checksums.txt
cosign verify-blob \
  --certificate-identity-regexp '^https://github.com/jakekiernan/actiontrust/\.github/workflows/release\.yml@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --signature actiontrust_0.1.0_linux_amd64.tar.gz.sig \
  --certificate actiontrust_0.1.0_linux_amd64.tar.gz.pem \
  actiontrust_0.1.0_linux_amd64.tar.gz

# GitHub artifact attestation
gh attestation verify actiontrust_0.1.0_linux_amd64.tar.gz --repo jakekiernan/actiontrust
```

`ghcr.io/jakekiernan/actiontrust:0.1.0` is published and has no cosign signature. Pin the Action and the GHCR image by digest:

```text
ghcr.io/jakekiernan/actiontrust@sha256:4fe58b2603c4c7ed73efaad7887fec5be30baeb673b29dec2e04db395fe2c8c5
```

Marketplace listing is a manual step in the GitHub UI after the first tagged release. This repository does not publish that listing.
