# RAID images

Public container images for RAID, the Rapid AI Development harness. They hold the toolchain only: no RAID code, no
Claude Code binary and no secrets. RAID installs its own code into the home volume at first start and pins these
images by digest (`harness/src/raid/data/container/images.json` in the RAID harness repository).

| Image | What it holds | Used for |
|---|---|---|
| `ghcr.io/joelpriddy/raid-toolchain` | Ubuntu 24.04, PowerShell 7, Python 3.12, uv, git, gh, OpenSSH client; user `raid` (uid 1000) | The base of the other two |
| `ghcr.io/joelpriddy/raid-control` | raid-toolchain plus Claude Code managed settings (`/etc/claude-code/managed-settings.json`, root-owned, 0444) and the VS Code Dev Containers machine settings with credential forwarding off | The long-lived `raid-control` agent container |
| `ghcr.io/joelpriddy/raid-ci` | raid-toolchain plus ShellCheck, jq, zip and unzip | CI worker containers |

Every image is built for `linux/amd64` and `linux/arm64` and published as one multi-arch index.

## How an image is made

- **Pinned inputs.** The Ubuntu base is pinned by index digest. Every apt package comes from one dated Ubuntu
  snapshot (`APT_SNAPSHOT`, snapshot.ubuntu.com), so each package version, dependencies included, is fixed. Every
  other download (PowerShell, uv, gh, ShellCheck, and the workflow tools) is a GitHub release asset checked against
  its SHA-256 in `pins/tools.txt` by `scripts/fetch-tool.sh`.
- **Build** (`.github/workflows/build.yml`, every push and pull request): rootless buildah on GitHub's free native
  runners, one per platform (no QEMU, no Docker). Trivy scans each image, and a fixable high or critical finding fails
  the build. Pull requests, forks included, run with read-only rights and never push.
- **Publish** (main only, the only job with `packages: write` and `id-token: write`): pushes each platform image by
  digest, makes one index per image, signs the index and its platform manifests keyless with cosign (Sigstore), and
  attaches an SPDX SBOM (Syft) for each platform and SLSA v1 provenance to the index with `cosign attest`. The signer
  identity is `https://github.com/joelpriddy/raid-images/.github/workflows/build.yml@refs/heads/main`, issuer
  `https://token.actions.githubusercontent.com`.
- **Secrets scan** (`.github/workflows/secrets-scan.yml`): gitleaks over the full git history on every push, pull
  request and week.
- **Weekly base bump** (`.github/workflows/base-bump.yml`): opens a pull request that moves the base digest and the
  apt snapshot. A person reviews and merges it; nothing is applied automatically. A pull request opened by the
  workflow does not start the build by itself: run the build workflow on its branch (Run workflow), or close and
  reopen the pull request.
- **Rules** (`tests/test_repo.py`, run in the lint job with actionlint and hadolint): actions pinned by commit SHA, no
  `pull_request_target`, read-only rights by default, signing rights only in the publish job on main, bases pinned by
  digest, a non-root final user, no `powershell` shim, every download pinned, no Docker.

Every tool used is free: GitHub Actions on a public repository, ghcr.io for public images, buildah, cosign, Syft,
Trivy, gitleaks, actionlint and hadolint.

## Verify an image

```sh
cosign verify ghcr.io/joelpriddy/raid-toolchain@sha256:<index digest> \
  --certificate-identity https://github.com/joelpriddy/raid-images/.github/workflows/build.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation --type slsaprovenance1 <same identity flags> ghcr.io/joelpriddy/raid-toolchain@sha256:<index digest>
cosign verify-attestation --type spdxjson <same identity flags> ghcr.io/joelpriddy/raid-toolchain@sha256:<index digest>
```

In RAID, `raid image verify` runs these checks for every pin, and also checks that the registry lists each pinned
platform digest under the pinned index.

## How RAID takes a new image

1. A change merges here and the build workflow publishes and signs it; its run summary lists each index digest.
2. A repin pull request in the RAID harness appends the new pin to `images.json` (history is append-only) after
   `raid image verify` passes.
3. The harness release candidate and a promotion bring it to production. Tags are never pinned.

## Repository settings

- `main` is protected: changes arrive by pull request, the `lint`, `build` and `gitleaks` checks must pass, and force
  pushes and deletion are off.
- Actions: "Allow GitHub Actions to create and approve pull requests" on (create only, for the weekly base bump).
- Packages: the three images are public.

## Local checks

```sh
python3 -m unittest discover -s tests -v
```

## License

MIT (see `LICENSE`). The images contain third-party software under its own licences (Ubuntu packages, PowerShell
(MIT), uv (MIT or Apache-2.0), gh (MIT), ShellCheck (GPL-3.0)); the SBOM attached to each image lists them.
