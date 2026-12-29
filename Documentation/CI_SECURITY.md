# CI and Release Security

The workflow in `.github/workflows/ci-gate.yml` summarizes validation results
for review. Its summary is informational. Keep commit signing and individual
security checks enabled. The GitHub CLI is optional.

## Repository setup

- Add the armored **public** package-signing key as the repository variable
  `PACKAGE_SIGNING_PUBLIC_KEY`. The corresponding private key must never be
  stored in GitHub Actions. Package signature validation fails until the
  trusted public key is configured.
- Enable Dependabot security alerts. The scheduled security audit queries the
  alerts API and reports open moderate-or-higher alerts.
- Configure the `release` GitHub environment with required reviewers and
  restrict deployment branches to `main`. `release-publish.yml` creates only
  a draft after a successful release-validation run.
- Add `SOURCEFORGE_MIRROR_MANIFEST_URL` as a repository variable pointing to
  an HTTPS JSON manifest on `sourceforge.net`. Its `files` array must contain
  entries shaped like `{"name":"release.iso","sha256":"<64 hex characters>"}`.
  Scheduled mirror checks compare the exact asset names and SHA-256 digests
  against the latest GitHub release.

## Pull request controls

- Commit signatures are checked by the workflow. Enforce them on `main` with a
  GitHub repository ruleset after existing unsigned pull requests have been
  updated.
- Use the `approved-multi-commit` label when a maintainer explicitly approves
  more than one commit in a pull request.
- Use the `maintainer-approved-sensitive-change` label for reviewed changes
  to package archives, kernel settings, PAM/SELinux configuration, or systemd
  units.

Kernel, SELinux, PAM, ISO, and reproducible-build checks inspect committed
configuration and package contents when available. They do not build or
modify the external staging trees described in `BUILD_ENVIRONMENT.md`.
