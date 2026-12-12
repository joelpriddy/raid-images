"""Write the SLSA v1 provenance predicate for one image index (cosign attest --type slsaprovenance1).

The builder id is the signer identity (this repository's build workflow on refs/heads/main); RAID's
`raid image verify` checks that the provenance builder equals the pinned signer and that the statement's subject is
the pinned index digest (cosign sets the subject). Standard library only.

Usage: provenance.py --builder-id <url> --repository <url> --commit <sha> --invocation <url> --base <ref@digest>
                     --image <name> linux/<arch>=sha256:<digest>...
"""

from __future__ import annotations

import argparse
import json
import re
import sys

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    for name in ("--builder-id", "--repository", "--commit", "--invocation", "--base", "--image"):
        ap.add_argument(name, required=True)
    ap.add_argument("platforms", nargs="+")
    a = ap.parse_args(argv)
    platforms = {}
    for item in a.platforms:
        plat, _, dig = item.partition("=")
        if not plat.startswith("linux/") or not DIGEST.match(dig):
            ap.error(f"bad platform digest {item!r}")
        platforms[plat] = dig
    if not re.match(r"^[0-9a-f]{40}$", a.commit):
        ap.error("--commit must be a full commit SHA")
    base_ref, _, base_digest = a.base.partition("@")
    predicate = {
        "buildDefinition": {
            "buildType": a.repository + "/build@v1",
            "externalParameters": {
                "workflow": {"repository": a.repository, "path": ".github/workflows/build.yml",
                             "ref": "refs/heads/main"},
                "image": a.image,
            },
            "internalParameters": {"platforms": platforms},
            "resolvedDependencies": [
                {"uri": f"git+{a.repository}@refs/heads/main", "digest": {"gitCommit": a.commit}},
                {"uri": base_ref, "digest": {"sha256": base_digest.split(":", 1)[-1]}},
            ],
        },
        "runDetails": {
            "builder": {"id": a.builder_id},
            "metadata": {"invocationId": a.invocation},
        },
    }
    sys.stdout.write(json.dumps(predicate, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
