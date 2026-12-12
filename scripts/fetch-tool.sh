#!/bin/sh
# Download one pinned file from pins/tools.txt, check its SHA-256 and leave it at <dest>.
# Usage: scripts/fetch-tool.sh <name> <arch> <dest> [pins-file]
# Exit codes: 0 fetched and verified, 1 download failed or the digest does not match, 2 invalid invocation or no pin.
set -eu
[ "$#" -ge 3 ] || { echo "usage: fetch-tool.sh <name> <arch> <dest> [pins-file]" >&2; exit 2; }
name=$1 arch=$2 dest=$3
pins=${4:-"$(dirname "$0")/../pins/tools.txt"}
line=$(awk -v n="$name" -v a="$arch" '$1 == n && $2 == a { print $3 " " $4; exit }' "$pins")
[ -n "$line" ] || { echo "fetch-tool: no pin for $name/$arch in $pins" >&2; exit 2; }
sha=${line%% *}
url=${line#* }
case "$url" in https://github.com/*) ;; *) echo "fetch-tool: $url is not a GitHub release URL" >&2; exit 2 ;; esac
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 --output "$dest" "$url" || exit 1
if ! printf '%s  %s\n' "$sha" "$dest" | sha256sum --check --status; then
    echo "fetch-tool: $name/$arch does not match its pinned SHA-256" >&2
    rm -f "$dest"
    exit 1
fi
echo "fetch-tool: $name/$arch verified ($sha)"
