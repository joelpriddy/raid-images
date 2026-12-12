"""Repository rules for the RAID images (Planning/Containerized-Harness-Plan.md AD3 in the RAID workspace).

Static checks only, standard library only (no YAML parser): they read the workflow and Containerfile text. actionlint
and hadolint run beside them in the build workflow's lint job. Run: python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import contextlib
import posixpath
import io
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
CONTAINERFILES = sorted((ROOT / "images").glob("*/Containerfile"))
PINS = ROOT / "pins" / "tools.txt"
sys.path.insert(0, str(ROOT / "scripts"))


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def jobs(text: str) -> dict[str, str]:
    """Each job's text, by name (two-space indented keys under 'jobs:')."""
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([A-Za-z0-9_-]+):\n", body, flags=re.M)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts), 2)}


def pins() -> list[tuple[str, str, str, str]]:
    rows = []
    for line in read(PINS).splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            rows.append(tuple(line.split()))
    return rows


class Workflows(unittest.TestCase):
    def test_there_are_the_three_workflows(self):
        self.assertEqual({p.name for p in WORKFLOWS}, {"build.yml", "base-bump.yml", "secrets-scan.yml"})

    def test_actions_are_pinned_by_commit_sha(self):
        for p in WORKFLOWS:
            for m in re.finditer(r"uses:\s*(\S+)(.*)", read(p)):
                self.assertRegex(m.group(1), r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$", f"{p.name}: {m.group(1)}")
                self.assertRegex(m.group(2), r"#\s*v\d", f"{p.name}: {m.group(1)} needs its version comment")

    def test_no_pull_request_target_and_read_only_by_default(self):
        for p in WORKFLOWS:
            text = read(p)
            self.assertNotIn("pull_request_target", text, p.name)
            self.assertNotIn("workflow_run", text, p.name)
            self.assertIn("\npermissions:\n  contents: read\n", text, f"{p.name}: top-level permissions")
            for name, job in jobs(text).items():
                self.assertIn("    permissions:\n", job, f"{p.name}/{name}: every job states its permissions")

    def test_signing_rights_only_in_the_publish_job_on_main(self):
        for p in WORKFLOWS:
            for name, job in jobs(read(p)).items():
                writes = {w for w in ("id-token: write", "packages: write") if w in job}
                if p.name == "build.yml" and name == "publish":
                    self.assertEqual(writes, {"id-token: write", "packages: write"})
                    # push and manual runs only: the weekly schedule and pull requests never publish
                    self.assertIn("if: (github.event_name == 'push' || github.event_name == 'workflow_dispatch') "
                                  "&& github.ref == 'refs/heads/main'", job)
                    self.assertIn("cosign sign --yes --recursive", job)
                    self.assertIn("--type spdxjson", job)
                    self.assertIn("--type slsaprovenance1", job)
                else:
                    self.assertEqual(writes, set(), f"{p.name}/{name}")
        bump = jobs(read(ROOT / ".github/workflows/base-bump.yml"))["bump"]
        self.assertIn("contents: write", bump)
        self.assertIn("if: github.ref == 'refs/heads/main'", bump)

    def test_the_signer_identity_is_this_workflow_on_main(self):
        text = read(ROOT / ".github/workflows/build.yml")
        self.assertIn('identity="$SERVER/$REPOSITORY/.github/workflows/build.yml@refs/heads/main"', text)
        self.assertNotIn("certificate-identity-regexp", text)

    def test_both_platforms_build_natively_and_trivy_gates(self):
        build = jobs(read(ROOT / ".github/workflows/build.yml"))["build"]
        self.assertIn("runner: ubuntu-24.04-arm", build)
        self.assertIn("--severity HIGH,CRITICAL --ignore-unfixed --exit-code 1", build)
        self.assertIn("contents: read", build)
        self.assertNotIn("qemu", build.lower())

    def test_publish_pushes_exactly_the_scanned_digests(self):
        text = read(ROOT / ".github/workflows/build.yml")
        build, publish = jobs(text)["build"], jobs(text)["publish"]
        self.assertIn("--skip-db-update", build)
        self.assertIn("--db-repository ghcr.io/aquasecurity/trivy-db:2,public.ecr.aws/aquasecurity/trivy-db:2", build)
        self.assertIn('> "out/$image-$ARCH.scanned"', build)
        self.assertIn("out/*.scanned", build)
        self.assertIn("skopeo copy --preserve-digests --digestfile", publish)
        self.assertIn('if [ "$digest" != "$scanned" ]; then', publish)
        self.assertNotRegex(publish, r"buildah push[^\n]*oci-archive:")
        # SBOMs to each platform manifest, provenance to the index
        self.assertIn('cosign attest --yes --type spdxjson --predicate "out/$image-$arch.spdx.json" "$ref@${entry#*=}"',
                      publish)
        self.assertIn('--type slsaprovenance1 --predicate "out/$image.provenance.json" "$ref@$index"', publish)
        for job in (build, publish):
            self.assertIn("sh scripts/require-versions.sh buildah skopeo", job)

    def test_required_check_names_match_the_readme(self):
        build = read(ROOT / ".github/workflows/build.yml")
        self.assertIn("    name: build (${{ matrix.arch }})\n", build)
        readme = read(ROOT / "README.md")
        for check in ("`lint`", "`build (amd64)`", "`build (arm64)`", "`gitleaks`"):
            self.assertIn(check, readme)

    def test_build_runs_of_different_events_never_replace_each_other(self):
        self.assertIn("group: build-${{ github.event_name }}-${{ github.ref }}", read(ROOT / ".github/workflows/build.yml"))

    def test_scans_cancel_superseded_pull_request_runs(self):
        for name in ("build.yml", "secrets-scan.yml"):
            self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
                          read(ROOT / ".github/workflows" / name), name)

    def test_codeowners_cover_the_workflows_and_rules(self):
        owners = read(ROOT / ".github/CODEOWNERS")
        for path in ("/.github/", "/tests/", "/pins/", "/scripts/", "/images/"):
            self.assertRegex(owners, rf"(?m)^{re.escape(path)} @\S+$")

    def test_shell_takes_effect_and_trivy_scans_a_layout(self):
        # buildah ignores SHELL in OCI format (every RUN then runs under /bin/sh without pipefail), so the images that
        # use SHELL are built in docker format; Trivy's --input reads an OCI layout directory, never the oci-archive.
        build = jobs(read(ROOT / ".github/workflows/build.yml"))["build"]
        uses_shell = any(re.search(r"(?m)^SHELL ", read(p)) for p in CONTAINERFILES)
        for line in re.findall(r"buildah build[^\n]*", build):
            if uses_shell:
                self.assertIn("--format docker", line)
        self.assertIn('trivy image --input "$scan"', build)
        self.assertNotRegex(build, r'trivy image --input "out/[^"]*\.tar"')
        self.assertIn('echo "$scanned" > "out/$image-$ARCH.scanned"', build)

    def test_the_stray_check_cannot_pass_when_apt_list_fails(self):
        # apt list runs on its own in the && chain, so its failure fails the build instead of yielding no strays.
        text = read(ROOT / "images/raid-toolchain/Containerfile")
        self.assertIn('installed=$(apt list --installed -o APT::Snapshot="${APT_SNAPSHOT}" 2>/dev/null)', text)
        self.assertNotRegex(text, r"apt list[^\n]*\|")

    def test_gitleaks_scans_the_full_history(self):
        text = read(ROOT / ".github/workflows/secrets-scan.yml")
        self.assertIn("fetch-depth: 0", text)
        self.assertIn('--log-opts="--all"', text)

    def test_no_docker(self):
        # Rootless buildah and Podman only: no Docker CLI, daemon, socket or compose file (plan non-goals).
        for p in [*WORKFLOWS, *CONTAINERFILES]:
            self.assertIsNone(re.search(r"\bdocker (build|run|push|login)|docker\.sock|docker/", read(p)), p.name)
        self.assertEqual(list(ROOT.rglob("*compose*.y*ml")), [])


class Containerfiles(unittest.TestCase):
    def test_bases_are_pinned_by_digest_or_the_toolchain_built_in_the_same_run(self):
        for p in CONTAINERFILES:
            froms = re.findall(r"^FROM (\S+)", read(p), flags=re.M)
            self.assertEqual(len(froms), 1, p)
            if p.parent.name == "raid-toolchain":
                self.assertRegex(froms[0], r"^docker\.io/library/ubuntu:24\.04@sha256:[0-9a-f]{64}$")
            else:
                self.assertEqual(froms[0], "${TOOLCHAIN_REF}", p)

    def test_non_root_last_and_no_remote_add(self):
        for p in CONTAINERFILES:
            text = read(p)
            users = re.findall(r"^USER (\S+)", text, flags=re.M)
            self.assertEqual(users[-1], "1000:1000", p)
            self.assertIsNone(re.search(r"^ADD ", text, flags=re.M), p)
            self.assertIsNone(re.search(r"curl[^\n]*\|\s*(ba)?sh", text), p)
            # No `powershell` shim (AD7): only pwsh is installed.
            self.assertIsNone(re.search(r"/bin/powershell\b|ln -s \S+ \S*/powershell\b", text), p)

    def test_one_apt_snapshot_everywhere(self):
        snaps = {m for p in CONTAINERFILES for m in re.findall(r"^ARG APT_SNAPSHOT=(\S+)$", read(p), flags=re.M)}
        self.assertEqual(len(snaps), 1)
        self.assertRegex(snaps.pop(), r"^\d{8}T\d{6}Z$")

    def test_archives_unpack_without_their_owners_or_modes(self):
        for p in CONTAINERFILES:
            # Join backslash continuations so flags on the next line count.
            joined = re.sub(r"\\\n\s*", " ", read(p))
            for args in re.findall(r"\btar\b([^\n]*)", joined):
                extracts = re.search(r"(?:^|\s)(?:-?[A-Za-z]*x[A-Za-z]*|--extract|--get)(?:\s|$)", args)
                if extracts and not ("--no-same-owner" in args and "--no-same-permissions" in args):
                    self.fail(f"{p.parent.name}: tar extracts with the archive's owners or modes: tar{args}")
        toolchain = read(ROOT / "images/raid-toolchain/Containerfile")
        self.assertIn('untar() { tar --no-same-owner --no-same-permissions "$@"; }', toolchain)
        self.assertIn("tar --no-same-owner --no-same-permissions -xJf", read(ROOT / "images/raid-ci/Containerfile"))

    def test_the_tar_rule_catches_every_extract_spelling(self):
        pattern = r"(?:^|\s)(?:-?[A-Za-z]*x[A-Za-z]*|--extract|--get)(?:\s|$)"
        for args in (" -xzf a.tgz", " xzf a.tgz", " xJf a", " --extract -f a", " -C d -xf a", " zxvf a"):
            self.assertRegex(args, pattern, args)
        for args in (" -czf a.tgz d", " --no-same-owner --no-same-permissions \"$@\"; }", " -tf a"):
            self.assertNotRegex(args, pattern, args)

    def test_build_files_are_bind_mounted_never_copied(self):
        for name in ("raid-toolchain", "raid-ci"):
            text = read(ROOT / "images" / name / "Containerfile")
            self.assertNotRegex(text, r"(?m)^COPY ", name)
            self.assertIn("--mount=type=bind,source=pins/tools.txt,target=/tmp/raid-build/tools.txt", text, name)
        ignore = read(ROOT / ".containerignore").splitlines()
        self.assertEqual(ignore[1], "*")
        for p in CONTAINERFILES:
            for src in re.findall(r"source=(\S+?),", read(p)) + re.findall(r"^COPY [^\n]* (\S+) \S+$", read(p),
                                                                              flags=re.M):
                self.assertIn("!" + src, ignore, f"{p.parent.name}: {src} is not in the build context")

    def test_snapshot_packages_are_checked(self):
        text = read(ROOT / "images/raid-toolchain/Containerfile")
        self.assertIn("ca-certificates openssl libssl3t64", text)
        self.assertIn("grep -F '[installed,local]'", text)

    def test_every_apt_source_comes_from_the_snapshot(self):
        mapping = ("Acquire::Snapshots::URI::Host::ports.ubuntu.com "
                   '"https://snapshot.ubuntu.com/ubuntu/@SNAPSHOTID@/";')
        self.assertIn(mapping, read(ROOT / "images/raid-toolchain/Containerfile"))
        for name in ("raid-toolchain", "raid-ci"):
            text = re.sub(r"\\\n\s*", " ", read(ROOT / "images" / name / "Containerfile"))
            # the lists check comes right after each snapshot update, before any install
            self.assertRegex(text, r'apt-get update --snapshot "\$\{APT_SNAPSHOT\}"  && for f in /var/lib/apt/lists/\*_InRelease;',
                             name)
            self.assertIn('[ -e "/var/lib/apt/lists/snapshot.ubuntu.com_ubuntu_${APT_SNAPSHOT}_dists_${f##*_dists_}" ]',
                          text, name)

    def test_hadolint_pragmas_sit_directly_above_their_run(self):
        # hadolint reads an ignore pragma only on the line right above the instruction: a comment between them
        # detaches it (8f873f0 put one there and lint failed on DL3008).
        for p in CONTAINERFILES:
            lines = read(p).splitlines()
            for i, line in enumerate(lines):
                if line.startswith("# hadolint ignore="):
                    self.assertRegex(lines[i + 1], r"^(RUN|FROM|COPY|ADD|USER|WORKDIR|ENV|ARG|LABEL|SHELL) ",
                                     f"{p.parent.name}:{i + 1}: the pragma is not directly above an instruction")
            for i, line in enumerate(lines):
                if re.match(r"RUN .*apt-get (update|install)", line):
                    self.assertTrue(lines[i - 1].startswith("# hadolint ignore=") and "DL3008" in lines[i - 1],
                                    f"{p.parent.name}:{i + 1}: an apt RUN without its DL3008 pragma")

    def test_the_toolchain_user_is_uid_1000_named_raid(self):
        text = read(ROOT / "images/raid-toolchain/Containerfile")
        self.assertIn("userdel --remove ubuntu", text)
        self.assertIn("useradd --uid 1000 --user-group --create-home --shell /bin/bash raid", text)


CHAIN = ("/home/raid", "/home/raid/.vscode-server", "/home/raid/.vscode-server/data",
         "/home/raid/.vscode-server/data/Machine", "/home/raid/.vscode-server/data/Machine/settings.json")


FILE_VERBS = {"chmod", "chown", "chgrp", "install", "mkdir", "mv", "ln", "rm", "cp", "touch", "tee", "setfacl",
              "sh", "bash", "env", "find", "xargs", "rsync", "tar", "dd", "truncate", "sed", "perl", "python3"}


def chain_modes(text: str) -> dict[str, tuple[str, str]]:
    """The final owner and mode of each chain path, replaying in file order the forms the Containerfile uses: COPY or
    ADD (any case) with --chown/--chmod onto a chain path, and RUN steps `chown OWNER PATH...`, `chmod MODE PATH...`
    and `install -d [-o U] [-g G] [-m M] PATH...` of raid's own folders directly in /home/raid (not chain paths).
    Paths are normalised with posixpath.normpath. It is not a shell, so it fails closed: exec-form RUN, any file
    command with a variable, glob or substitution, a relative path, a /home path it cannot place, an unmodelled
    command (mkdir, mv, ln, sh -c and the like) touching /home, or another instruction naming /home raises
    AssertionError."""
    state = {p: ("?", "?") for p in CHAIN}
    joined = re.sub(r"\\\n\s*", " ", text)

    def absolute(word: str, where: str) -> str:
        if not word.startswith("/"):
            raise AssertionError(f"relative path in a file command: {where}")
        return posixpath.normpath(word)

    for line in joined.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        head = stripped.split(None, 1)[0].upper()
        if head in ("COPY", "ADD"):
            m = re.match(r"(?i)(?:COPY|ADD) ((?:--\S+ )*)\S+ (\S+)$", stripped)
            dest = posixpath.normpath(m.group(2)) if m and m.group(2).startswith("/") else None
            if dest is None:
                raise AssertionError(f"unmodelled {head}: {stripped}")
            if dest.startswith("/home"):
                if dest not in state:
                    raise AssertionError(f"{head} into /home outside the chain: {stripped}")
                flags = dict(f.split("=", 1) for f in m.group(1).split() if "=" in f)
                state[dest] = (flags.get("--chown", "0:0"), flags.get("--chmod", "?"))
            continue
        if head != "RUN":
            if "/home" in stripped and head not in ("WORKDIR", "LABEL"):
                raise AssertionError(f"unmodelled instruction naming /home: {stripped}")
            continue
        body = stripped[3:].strip()
        if body.startswith("["):
            raise AssertionError(f"exec-form RUN: {stripped}")
        for cmd in re.split(r"&&|\|\||;|\|", body):
            words = cmd.split()
            if not words:
                continue
            verb = words[0]
            if verb not in FILE_VERBS:
                if "/home" in cmd:
                    raise AssertionError(f"unmodelled command naming /home: {cmd.strip()}")
                continue
            if re.search(r"[$*?\[\]`{}]", cmd):
                raise AssertionError(f"variable, glob or substitution in a file command: {cmd.strip()}")
            if verb in ("chown", "chmod"):
                if len(words) < 3 or words[1].startswith("-"):
                    raise AssertionError(f"unmodelled {verb}: {cmd.strip()}")
                for w in words[2:]:
                    t = absolute(w, cmd.strip())
                    if t.startswith("/home"):
                        if t not in state:
                            raise AssertionError(f"{verb} of a /home path outside the chain: {cmd.strip()}")
                        state[t] = (words[1], state[t][1]) if verb == "chown" else (state[t][0], words[1])
            elif verb == "install" and words[1:2] == ["-d"]:
                rest = words[2:]
                while rest and rest[0] in ("-o", "-g", "-m"):
                    rest = rest[2:]
                for w in rest:
                    t = absolute(w, cmd.strip())
                    if t.startswith("/home") and (posixpath.dirname(t) != "/home/raid" or t in state):
                        raise AssertionError(f"install -d near the chain: {cmd.strip()}")
            elif "/home" in cmd or any(not w.startswith(("-", "/")) for w in words[1:]):
                raise AssertionError(f"unmodelled {verb} near /home or with a relative path: {cmd.strip()}")
    return state


class Pins(unittest.TestCase):
    def test_every_pin_is_a_github_release_asset_with_a_sha256(self):
        seen = set()
        for name, arch, sha, url in pins():
            self.assertIn(arch, ("amd64", "arm64"))
            self.assertRegex(sha, r"^[0-9a-f]{64}$")
            self.assertRegex(url, r"^https://github\.com/[\w.-]+/[\w.-]+/releases/download/\S+$")
            self.assertNotIn((name, arch), seen, f"{name}/{arch} pinned twice")
            seen.add((name, arch))
        for name in {n for n, _ in seen}:
            self.assertEqual({a for n, a in seen if n == name}, {"amd64", "arm64"}, name)

    def test_every_fetched_tool_is_pinned(self):
        names = {row[0] for row in pins()}
        used = set()
        for p in [*WORKFLOWS, *CONTAINERFILES]:
            for tool in re.findall(r'\bsh (?:\S*fetch-tool\.sh|"\$fetch")[ \t]+(\w+)', read(p)):
                self.assertIn(tool, names, p.name)
                used.add(tool)
        self.assertEqual(used, names, "a pin nothing fetches")


class Settings(unittest.TestCase):
    def test_managed_settings(self):
        s = json.loads(read(ROOT / "images/raid-control/managed-settings.json"))
        perms = s["permissions"]
        # Both keys under permissions (S4-F1: at the top level disableBypassPermissionsMode is ignored).
        self.assertEqual(perms["disableBypassPermissionsMode"], "disable")
        self.assertEqual(perms["disableAutoMode"], "disable")
        self.assertNotIn("disableBypassPermissionsMode", s)
        for key in ("allowManagedHooksOnly", "allowManagedPermissionRulesOnly"):
            self.assertNotIn(key, s)
            self.assertNotIn(key, perms)
        for rule in perms["ask"] + perms["deny"]:
            self.assertRegex(rule, r"^(Read|Edit|Write)\(//", rule)
        self.assertIn("Read(//run/secrets/**)", perms["deny"])
        for path in ("//home/raid/.vscode-server/data/Machine/settings.json", "//home/raid/.git-credentials",
                     "//home/raid/.ssh/**", "//home/raid/.claude/.credentials.json", "//home/raid/.config/gh/hosts.yml",
                     "//run/secrets/**"):
            for tool in ("Edit", "Write"):
                self.assertIn(f"{tool}({path})", perms["deny"])
        for path in ("//home/raid/.git-credentials", "//home/raid/.ssh/**"):
            self.assertIn(f"Read({path})", perms["deny"])
        self.assertEqual(s["env"]["DISABLE_AUTOUPDATER"], "1")

    def test_vscode_machine_settings_forward_no_credentials(self):
        s = json.loads(read(ROOT / "images/raid-control/vscode-machine-settings.json"))
        self.assertIs(s["dev.containers.copyGitConfig"], False)
        self.assertEqual(s["dev.containers.gitCredentialHelperConfigLocation"], "none")
        self.assertIs(s["dev.containers.dockerCredentialHelper"], False)
        # forwardWSLServices is a host (Windows user) setting; in the container it has no effect (README, F23)
        self.assertNotIn("dev.containers.forwardWSLServices", s)
        self.assertIs(s["extensions.autoUpdate"], False)

    def test_control_ships_both_files(self):
        text = read(ROOT / "images/raid-control/Containerfile")
        self.assertIn("--chown=0:0 --chmod=0444 images/raid-control/managed-settings.json "
                      "/etc/claude-code/managed-settings.json", text)
        # The machine settings and their folder are root-owned in the image (Podman's copy-up keeps owner and mode);
        # data/ is root:raid with the sticky bit, so raid cannot rename Machine/ away.
        self.assertIn("COPY --chown=0:0 --chmod=0444 images/raid-control/vscode-machine-settings.json "
                      "/home/raid/.vscode-server/data/Machine/settings.json", text)
        self.assertIn("chown 0:0 /home/raid/.vscode-server/data/Machine", text)
        self.assertIn("chmod 0755 /home/raid/.vscode-server/data/Machine", text)
        # Renaming needs write permission on the parent only: every directory from /home/raid down to Machine/ is
        # root:raid with the sticky bit, so raid cannot move any of them aside (review round 3).
        self.assertEqual(chain_modes(text), {
            "/home/raid": ("0:1000", "1775"),
            "/home/raid/.vscode-server": ("0:1000", "1775"),
            "/home/raid/.vscode-server/data": ("0:1000", "1775"),
            "/home/raid/.vscode-server/data/Machine": ("0:0", "0755"),
            "/home/raid/.vscode-server/data/Machine/settings.json": ("0:0", "0444"),
        })

    def test_chain_modes_sees_a_later_change(self):
        base = read(ROOT / "images/raid-control/Containerfile")
        for bad in ("RUN chmod 0775 /home/raid", "RUN chown raid /home/raid", "RUN chown 1000 /home/raid/.vscode-server",
                    "RUN install -d -m 0777 /home/raid/.vscode-server/data", "RUN chown -R 1000:1000 /home/raid",
                    "COPY --chown=1000:1000 x /home/raid/.vscode-server/data/Machine/settings.json",
                    "RUN chmod 0775 /home/raid/", "RUN chown 1000:1000 /home/raid/.vscode-server/./data",
                    "add --chown=1000:1000 x /home/raid/.vscode-server/data/Machine/settings.json",
                    "ADD x /home/raid/.vscode-server/data/Machine/settings.json", "run chmod 0777 /home/raid",
                    'RUN ["chmod", "0777", "/home/raid"]', "RUN sh -c 'chmod 0777 /home/raid'",
                    "RUN d=/home/raid && chmod 0777 $d", "RUN chmod 0777 /home/rai*", "RUN mkdir /home/raid/x",
                    "RUN cd /home/raid && chmod 0777 .vscode-server", "WORKDIR /home/raid\nRUN chmod 0777 ."):
            with self.assertRaises(AssertionError, msg=bad):
                self.assertEqual(chain_modes(base + "\n" + bad + "\n"), chain_modes(base))


class Scripts(unittest.TestCase):
    def test_require_versions_knows_the_runner_tools(self):
        text = read(ROOT / "scripts/require-versions.sh")
        self.assertIn("buildah) min=1.33.0", text)
        self.assertIn("skopeo) min=1.13.0", text)

    def test_provenance_names_the_signer_as_builder(self):
        import provenance

        out = io.StringIO()
        ident = "https://github.com/joelpriddy/raid-images/.github/workflows/build.yml@refs/heads/main"
        with contextlib.redirect_stdout(out):
            provenance.main(["--builder-id", ident, "--repository", "https://github.com/joelpriddy/raid-images",
                             "--commit", "a" * 40, "--invocation", "https://example.invalid/run/1",
                             "--base", "docker.io/library/ubuntu@sha256:" + "b" * 64, "--image", "raid-toolchain",
                             "linux/amd64=sha256:" + "c" * 64, "linux/arm64=sha256:" + "d" * 64])
        doc = json.loads(out.getvalue())
        self.assertEqual(doc["runDetails"]["builder"]["id"], ident)
        self.assertEqual(set(doc["buildDefinition"]["internalParameters"]["platforms"]), {"linux/amd64", "linux/arm64"})

    def test_the_bump_patterns_match_the_current_files(self):
        import bump_base

        text = read(ROOT / "images/raid-toolchain/Containerfile")
        self.assertEqual(len(bump_base.FROM.findall(text)), 1)
        for name in ("raid-toolchain", "raid-ci"):
            self.assertEqual(len(bump_base.SNAPSHOT.findall(read(ROOT / "images" / name / "Containerfile"))), 1, name)


if __name__ == "__main__":
    unittest.main()
