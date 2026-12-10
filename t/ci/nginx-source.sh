#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
cat > Dockerfile <<'EOF'
ARG RESTY_NGINX_VERSION="1.31.11"
ARG RESTY_MAJOR_VERSION=2
ARG RESTY_RELEASE_VERSION=408
EOF
[[ $(bash "$repo/util/openresty-version.sh" Dockerfile) == 1.31.11.2.408 ]]
for arg in RESTY_NGINX_VERSION RESTY_MAJOR_VERSION RESTY_RELEASE_VERSION; do
    sed "/^ARG $arg=/d" Dockerfile > missing
    if bash "$repo/util/openresty-version.sh" missing; then exit 1; fi
    sed "s/^ARG $arg=.*/ARG $arg=invalid/" Dockerfile > invalid
    if bash "$repo/util/openresty-version.sh" invalid; then exit 1; fi
done
mkdir -p nginx-1.31.11/src bundle/src
printf 'original\nline 2\nline 3\nline 4\nline 5\nlast\n' > nginx-1.31.11/src/file.c
tar czf nginx.tar.gz nginx-1.31.11
sed 's/last/vendor/' nginx-1.31.11/src/file.c > bundle/src/file.c
printf '%s\n' 'diff --git a/src/file.c b/src/file.c' '--- a/src/file.c' '+++ b/src/file.c' '@@ -1,2 +1,2 @@' '-original' '+extension' ' line 2' > extension.patch
# Exercise an actual three-way integration and the subsequent compatibility patch.
printf '%s\n' 'diff --git a/src/file.c b/src/file.c' '--- a/src/file.c' '+++ b/src/file.c' '@@ -4,3 +4,3 @@' ' line 4' ' line 5' '-vendor' '+vendor integrated' > compat.patch
printf '%s\n' b8d77f287383147750b10c3d6a7af3705fa802887a5b72e1d82d0a2097d9c82c > source.sha256
# Detect unexpected upstream output even in a file outside the extension diff.
printf 'unexpected\n' > bundle/src/other.c
if python3 "$repo/util/apply-nginx-extensions.py" bundle nginx.tar.gz extension.patch compat.patch --source-checksum source.sha256 2>error; then exit 1; fi
grep -Fq 'unexpected OpenResty-patched nginx source' error
rm bundle/src/other.c
python3 "$repo/util/apply-nginx-extensions.py" bundle nginx.tar.gz extension.patch compat.patch --source-checksum source.sha256
grep -Fxq extension bundle/src/file.c
grep -Fxq 'vendor integrated' bundle/src/file.c
# A changed vendor hunk must fail closed, not silently select one side.
sed 's/original/conflicting/' nginx-1.31.11/src/file.c > bundle/src/file.c
if python3 "$repo/util/apply-nginx-extensions.py" bundle nginx.tar.gz extension.patch compat.patch 2>error; then exit 1; fi
grep -Fxq conflicting bundle/src/file.c
# Resolve exactly a known overlap; fail on an unexpected one, with no partial writes.
printf '%s\n' 'diff --git a/src/file.c b/src/file.c' '--- a/src/file.c' '+++ b/src/file.c' '@@ -1,6 +1,2 @@' '-<<<<<<<<< openresty' '-conflicting' '-=========' '-extension' '->>>>>>>>> nginx-ext' '+vendor and extension' ' line 2' > known.patch
python3 "$repo/util/apply-nginx-extensions.py" bundle nginx.tar.gz extension.patch known.patch
grep -Fxq 'vendor and extension' bundle/src/file.c
sed 's/original/unexpected/' nginx-1.31.11/src/file.c > bundle/src/file.c
: > empty.patch
if python3 "$repo/util/apply-nginx-extensions.py" bundle nginx.tar.gz extension.patch empty.patch 2>error; then exit 1; fi
grep -Fq 'unresolved OpenResty integration: src/file.c' error
grep -Fxq unexpected bundle/src/file.c
mkdir upstream
# A branch with the release name cannot substitute for the official tag.
git init -q -b release-1.31.11 nginx
git -C nginx -c user.name=test -c user.email=test@example.invalid -c commit.gpgSign=false commit -q --allow-empty -m fixture
if bash "$repo/util/prepare-nginx-source.sh" upstream nginx 1.31.11 1.31.11.2.408 2>error; then exit 1; fi
grep -Fxq 'nginx release tag not found: refs/tags/release-1.31.11' error
[[ ! -e upstream/work ]]
git -C nginx tag release-1.31.11
mkdir -p upstream/util upstream/patches/nginx/1.31.11
printf 'original\n' > upstream/patches/nginx/1.31.11/test.patch
printf '#!/bin/sh\nexit 99\n' > upstream/util/ver
printf '#!/bin/sh\ntouch "$2"\n' > upstream/util/repack-nginx-for-openresty
chmod +x upstream/util/{ver,repack-nginx-for-openresty}
bash "$repo/util/prepare-nginx-source.sh" upstream nginx 1.31.11 1.31.11.2.408
[[ $(upstream/util/ver) == 1.31.11.2.408 && -f upstream/work/nginx-1.31.11.tar.gz ]]
grep -Fxq original upstream/patches/nginx/1.31.11/test.patch
echo 'PASS: official nginx patch series, release tag lookup and source composition'
