#!/usr/bin/env bash
# Prepare the local nginx input consumed by OpenResty's util/mirror-tarballs.
set -euo pipefail

root=$(cd "$1" && pwd)
nginx_repo=$(cd "$2" && pwd)
version=$3
bundle=$4
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ ${bundle%.*.*} == "$version" && ${bundle##*.} =~ ^[0-9]+$ ]]
revision=${bundle%.*}
[[ ${revision##*.} =~ ^[0-9]+$ ]]
tag="refs/tags/release-$version"
if ! git -C "$nginx_repo" rev-parse --verify --quiet "$tag^{commit}" >/dev/null; then
    echo "nginx release tag not found: $tag" >&2
    exit 1
fi
cd "$root"
if [[ ! -d patches/nginx/$version ]]; then
    echo "OpenResty has no nginx $version patch series" >&2
    exit 1
fi
# Keep the vendor header revision stable for the source checksum; the final
# binary and archive use the complete local bundle version.
cat > util/ver <<EOF
#!/bin/sh
main_ver=$version
minor_ver=1
version=$bundle
printf '%s\n' "\$version"
EOF
mkdir -p work
# This packaging helper normally uploads its output. The bundle uses only the
# local archive; get-tarball will find it in work/ before attempting a download.
NGINX_REPO="$nginx_repo" SCP_BIN=true ./util/repack-nginx-for-openresty "$version" "work/nginx-$version.tar.gz" >work/repack-nginx.log
