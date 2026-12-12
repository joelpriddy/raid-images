# RAID images

Public container images for RAID, the Rapid AI Development harness. They hold the toolchain only: no RAID code, no
Claude Code binary and no secrets. RAID installs its own code into the home volume at first start and pins these
images by digest (`harness/src/raid/data/container/images.json` in the RAID harness repository).

| Image | What it holds | Used for |
|---|---|---|
| `ghcr.io/joelpriddy/raid-toolchain` | Ubuntu 24.04, PowerShell 7, Python 3.12, uv, git, gh, OpenSSH client; user `raid` (uid 1000) | The base of the other two |
| `ghcr.io/joelpriddy/raid-control` | raid-toolchain plus Claude Code managed settings (`/etc/claude-code/managed-settings.json`, root-owned, 0444) and the VS Code Dev Containers machine settings with credential forwarding off (root-owned, 0444, in a root-owned `Machine/` folder, with `/home/raid`, `.vscode-server/` and `data/` `root:raid` and sticky so `raid` cannot move them aside; RAID checks the chain on every attach; WSL service forwarding is a host setting: `dev.containers.forwardWSLServices: false` in the Windows user's VS Code settings) | The long-lived `raid-control` agent container |
| `ghcr.io/joelpriddy/raid-ci` | raid-toolchain plus ShellCheck, jq, zip and unzip | CI worker containers |

Every image is built for `linux/amd64` and `linux/arm64` and published as one multi-arch index.

## How an image is made

- **Pinned inputs.** The Ubuntu base is pinned by index digest. Every apt package comes from one dated Ubuntu
  snapshot (`APT_SNAPSHOT`, snapshot.ubuntu.com), so each package version, dependencies included, is fixed; the
  toolchain build fails if any installed package has a version the snapshot does not hold, or if any apt source has
  no snapshot counterpart (`ports.ubuntu.com`, the arm64 archive, is mapped to `snapshot.ubuntu.com/ubuntu`, which
  serves every architecture, in `/etc/apt/apt.conf.d/50raid-snapshot`). ca-certificates, openssl and libssl3t64
  come from the live archive first, for HTTPS, and are reinstalled at the snapshot version. Every
  other download (PowerShell, uv, gh, ShellCheck, and the workflow tools) is a GitHub release asset checked against
  its SHA-256 in `pins/tools.txt` by `scripts/fetch-tool.sh`, bind-mounted into the build step (never copied into a
  layer) and unpacked without the archive's owners or modes. `.containerignore` admits only the files the builds read.
- **Build** (`.github/workflows/build.yml`, every push, pull request and week): rootless buildah on GitHub's free
  native runners, one per platform (no QEMU, no Docker; `scripts/require-versions.sh` fails below buildah 1.33 or
  skopeo 1.13). Trivy scans each image, and a fixable high or critical finding fails the build; its database is
  downloaded once per job from a mirror list and its version goes in the run summary. Each job records the manifest
  digest it scanned. Pull requests, forks included, run with read-only rights and never push.
- **Publish** (main, on a push or a manual run; the weekly run builds and scans only; the only job with
  `packages: write` and `id-token: write`): copies each platform image with `skopeo copy --preserve-digests` and stops
  if a pushed digest is not the scanned one, makes one index per image, signs the index and its platform manifests
  keyless with cosign (Sigstore), and attests an SPDX SBOM (Syft) to each platform manifest and SLSA v1 provenance to
  the index with `cosign attest`. The signer
  identity is `https://github.com/joelpriddy/raid-images/.github/workflows/build.yml@refs/heads/main`, issuer
  `https://token.actions.githubusercontent.com`.
- **Secrets scan** (`.github/workflows/secrets-scan.yml`): gitleaks over the full git history on every push, pull
  request and week.
- **Weekly base bump** (`.github/workflows/base-bump.yml`): opens a pull request that moves the base digest and the
  apt snapshot. A person reviews and merges it; nothing is applied automatically. A pull request opened by the
  workflow does not start any check by itself: close and reopen the pull request, which starts both build and
  secrets-scan (or start each with Run workflow on its branch).
- **Rules** (`tests/test_repo.py`, run in the lint job with actionlint and hadolint): actions pinned by commit SHA, no
  `pull_request_target`, read-only rights by default, signing rights only in the publish job on main, bases pinned by
  digest, a non-root final user, no `powershell` shim, every download pinned, no Docker.

Every tool used is free: GitHub Actions on a public repository (the arm64 runners `ubuntu-24.04-arm` are free only
for public repositories; a private copy of this repository would pay for them), ghcr.io for public images, buildah, cosign, Syft,
Trivy, gitleaks, actionlint and hadolint.

## Verify an image

```sh
cosign verify ghcr.io/joelpriddy/raid-toolchain@sha256:<index digest> \
  --certificate-identity https://github.com/joelpriddy/raid-images/.github/workflows/build.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation --type slsaprovenance1 <same identity flags> ghcr.io/joelpriddy/raid-toolchain@sha256:<index digest>
cosign verify-attestation --type spdxjson <same identity flags> ghcr.io/joelpriddy/raid-toolchain@sha256:<platform digest>
```

The SBOM is attested to each platform manifest, so its check names a platform digest (the run summary lists them).

In RAID, `raid image verify` runs these checks for every pin, and also checks that the registry lists each pinned
platform digest under the pinned index.

## How RAID takes a new image

1. A change merges here and the build workflow publishes and signs it; its run summary lists each index digest.
2. A repin pull request in the RAID harness appends the new pin to `images.json` (history is append-only) after
   `raid image verify` passes.
3. The harness release candidate and a promotion bring it to production. Tags are never pinned.

## Repository settings

- `main` is protected by two rulesets, so the Owner, the only code owner, can merge their own pull requests without
  skipping a check:
  1. **Checks** (target `main`, bypass list empty): require a pull request; require the status checks `lint`,
     `build (amd64)`, `build (arm64)` and `gitleaks` to pass; block force pushes and deletion. No one bypasses it.
  2. **Review** (target `main`): require one approval and review from Code Owners (`.github/CODEOWNERS` covers the
     workflows, the rules in `tests/`, the pins, the scripts and the images); bypass list: the Owner (repository
     admin role), mode "for pull requests only", so a bypass skips only the review, on a pull request, and never the
     checks of ruleset 1.
- Actions: "Require approval for all outside collaborators" for workflows from forks; "Allow GitHub Actions to create
  and approve pull requests" on (create only, for the weekly base bump).
- Packages: after the first publish, set each of the three packages to public (Package settings, Change visibility);
  a new GHCR package starts private, and RAID pulls anonymously.

## Local checks

```sh
python3 -m unittest discover -s tests -v
```

## License

MIT (see `LICENSE`). The images contain third-party software under its own licences (Ubuntu packages, PowerShell
(MIT), uv (MIT or Apache-2.0), gh (MIT), ShellCheck (GPL-3.0)); the SBOM attached to each image lists them.
