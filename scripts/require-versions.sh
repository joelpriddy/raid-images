#!/bin/sh
# Print each named runner tool's version and fail when it is older than RAID's minimum: buildah 1.33 (RUN --mount
# bind, --platform), skopeo 1.13 (copy --preserve-digests --digestfile). Ubuntu 24.04 runners ship both.
# Usage: sh scripts/require-versions.sh buildah skopeo
set -eu
status=0
for tool in "$@"; do
  case "$tool" in
    buildah) min=1.33.0 ;;
    skopeo) min=1.13.0 ;;
    *) echo "require-versions: no minimum for $tool" >&2; exit 2 ;;
  esac
  if ! command -v "$tool" > /dev/null 2>&1; then
    echo "require-versions: $tool is not installed" >&2
    status=1
    continue
  fi
  line=$("$tool" --version)
  echo "$line"
  have=$(printf '%s\n' "$line" | sed -n 's/^[^0-9]*\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')
  lowest=$(printf '%s\n%s\n' "$min" "$have" | sort -V | head -n 1)
  if [ -z "$have" ] || [ "$lowest" != "$min" ]; then
    echo "require-versions: $tool $have is older than $min" >&2
    status=1
  fi
done
exit "$status"
