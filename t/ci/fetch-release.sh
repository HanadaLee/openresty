#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

cat > curl <<'SH'
#!/bin/sh
set -eu
for url do :; done
printf '%s\n' "$url" >> calls
case "$url" in
    https://mirror.example/*) status=$MIRROR_STATUS ;;
    *) status=$ORIGIN_STATUS ;;
esac
printf '%s' "$status"
[ "$status" = 200 ] || exit 22
SH
chmod +x curl
export PATH="$work:$PATH"

path=owner/pkg/releases/download/v1/pkg.tar.gz
origin=https://github.com/$path
mirror=https://mirror.example/$path

check() {
    local url=$1 expected_rc=$2 rc=0
    shift 2
    : > calls
    sh "$repo/util/fetch-release.sh" "$url" || rc=$?
    [[ $rc == "$expected_rc" ]]
    diff -u <(printf '%s\n' "$@") calls
}

export RESTY_RELEASE_FALLBACK=mirror.example ORIGIN_STATUS=200 MIRROR_STATUS=200
check "$origin" 0 "$origin"
ORIGIN_STATUS=404 check "$origin" 22 "$origin"
ORIGIN_STATUS=618 check "$origin" 0 "$origin" "$mirror"
ORIGIN_STATUS=618 MIRROR_STATUS=404 check "$origin" 22 "$origin" "$mirror"
ORIGIN_STATUS=618 RESTY_RELEASE_FALLBACK= check "$origin" 22 "$origin"
ORIGIN_STATUS=618 check "https://custom.example/$path" 22 "https://custom.example/$path"
