"""Weekly base bump: resolve the current docker.io/library/ubuntu:24.04 index digest and a new Ubuntu snapshot id, and
write both into the Containerfiles (Planning/Containerized-Harness-Plan.md AD3, Q27). Prints `changed` or
`unchanged`. The workflow opens a pull request for a change; it is reviewed and merged by a person, and reaches RAID
only through a repin pull request and a promotion. Standard library only; anonymous Docker Hub token.

Usage: python3 scripts/bump_base.py [--snapshot YYYYMMDDT000000Z] [--root .]
Exit codes: 0 done, 1 the registry could not be read.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import urllib.request
from pathlib import Path

TOKEN = "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/ubuntu:pull"
MANIFEST = "https://registry-1.docker.io/v2/library/ubuntu/manifests/24.04"
INDEX_TYPES = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"
FROM = re.compile(r"^FROM docker\.io/library/ubuntu:24\.04@sha256:[0-9a-f]{64}$", re.M)
SNAPSHOT = re.compile(r"^ARG APT_SNAPSHOT=\d{8}T\d{6}Z$", re.M)


def current_digest() -> str:
    with urllib.request.urlopen(TOKEN, timeout=30) as resp:  # noqa: S310 (fixed https URL)
        token = json.load(resp)["token"]
    req = urllib.request.Request(MANIFEST, method="HEAD",
                                 headers={"Authorization": f"Bearer {token}", "Accept": INDEX_TYPES})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
        digest = resp.headers.get("Docker-Content-Digest", "")
    if not re.match(r"^sha256:[0-9a-f]{64}$", digest):
        raise ValueError("no index digest in the registry's answer")
    return digest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshot", default=dt.datetime.now(dt.UTC).strftime("%Y%m%dT000000Z"))
    ap.add_argument("--root", default=".")
    a = ap.parse_args(argv)
    try:
        digest = current_digest()
    except (OSError, ValueError, KeyError) as exc:
        sys.stderr.write(f"bump_base: {type(exc).__name__}: {exc}\n")
        return 1
    changed = False
    for path in sorted(Path(a.root, "images").glob("*/Containerfile")):
        text = path.read_text(encoding="utf-8")
        new = FROM.sub(f"FROM docker.io/library/ubuntu:24.04@{digest}", text)
        new = SNAPSHOT.sub(f"ARG APT_SNAPSHOT={a.snapshot}", new)
        if new != text:
            path.write_text(new, encoding="utf-8", newline="\n")
            changed = True
    sys.stdout.write(("changed" if changed else "unchanged") + f" {digest} {a.snapshot}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
