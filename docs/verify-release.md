# Verify a release

These commands check a published GitHub release. They do not install anything from an unsigned URL.

```bash
# Checksums and cosign keyless signatures
gh release download v0.1.0 --repo jakekiernan/actiontrust
cosign verify-blob \
  --certificate-identity-regexp 'https://github.com/jakekiernan/actiontrust/.github/workflows/release.yml@refs/tags/v0.1.0' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --signature actiontrust_0.1.0_linux_amd64.tar.gz.sig \
  --certificate actiontrust_0.1.0_linux_amd64.tar.gz.pem \
  actiontrust_0.1.0_linux_amd64.tar.gz

# GitHub artifact attestation
gh attestation verify actiontrust_0.1.0_linux_amd64.tar.gz --repo jakekiernan/actiontrust
```

Pin the Action and the GHCR image by digest after the release exists:

```text
ghcr.io/jakekiernan/actiontrust@sha256:<digest>
```

Marketplace listing is a manual step in the GitHub UI after the first tagged release. This repository does not publish that listing.
