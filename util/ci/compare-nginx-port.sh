#!/usr/bin/env bash
# Compare vendor inputs before applying nginx-ext when a native series replaces a port.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
before=${1:-}
if [[ -z $before || $before =~ ^0+$ ]]; then exit 0; fi
if [[ ! $before =~ ^[[:xdigit:]]{40}$ ]]; then
    before=$(git rev-parse --verify --end-of-options "$before^{commit}")
fi
if ! git cat-file -e "$before^{commit}" 2>/dev/null; then
    git fetch --no-tags --depth=1 origin "$before"
fi
version=$(bash util/openresty-version.sh Dockerfile)
nginx=${version%.*.*}
port=patches/openresty-nginx/$nginx/base
if [[ -e $port ]] || ! git cat-file -e "$before:$port" 2>/dev/null; then exit 0; fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for side in port official; do
    ref=HEAD
    if [[ $side == port ]]; then ref=$before; fi
    mkdir "$work/$side-src" "$work/$side"
    git archive "$ref" | tar -xf - -C "$work/$side-src"
    image=$(docker build --quiet --target openresty-bundle --build-arg "RESTY_NGINX_VERSION=$nginx" "$work/$side-src")
    docker run --rm --network none --entrypoint cat "$image" /openresty.tar.gz |
        tar -xz -C "$work/$side" --strip-components=3 --wildcards \
            "openresty-*/bundle/nginx-$nginx/configure" "openresty-*/bundle/nginx-$nginx/auto" "openresty-*/bundle/nginx-$nginx/src"
done
# Keep the actual diff in CI output even if the expected checksum still needs review.
rc=0
(diff -ru "$work/port" "$work/official") || rc=$?
if (( rc > 1 )); then exit "$rc"; fi
python3 - "$work" "$nginx" <<'PY'
from pathlib import Path
import runpy
import sys
root, version = Path(sys.argv[1]), sys.argv[2]
check = runpy.run_path('util/apply-nginx-extensions.py')['check_vendor_source']
for side in ('port', 'official'):
    checksum = root / (side + '-src') / 'patches/nginx-compat' / (version + '.sha256')
    check(root / side, checksum)
PY
