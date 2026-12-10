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
ports=$(cd "$5" && pwd)
cd "$root"
target=patches/nginx/$version
port=$ports/$version
vendor_revision=1
if [[ -d $target ]]; then
    if [[ -e $port ]]; then
        echo "OpenResty supplies nginx $version patches; compare and remove the local port" >&2
        exit 1
    fi
else
    if [[ ! -f $port/base ]]; then
        echo "No official or local OpenResty patch series for nginx $version" >&2
        exit 1
    fi
    base=$(cat "$port/base")
    if [[ ! $base =~ ^([0-9]+\.[0-9]+\.[0-9]+)\.([0-9]+)$ ]]; then
        echo "Invalid OpenResty patch base: $base" >&2
        exit 1
    fi
    source=${BASH_REMATCH[1]}
    vendor_revision=${BASH_REMATCH[2]}
    # Copy in upstream order of application (controlled by mirror-tarballs).
    # -p1 discards the old top-level path; keep patch contents byte-for-byte.
    shopt -s nullglob
    inherited=(patches/nginx/"$source"/nginx-"$source"-*.patch)
    if (( ${#inherited[@]} == 0 )); then
        echo "No upstream patches for declared port base $base" >&2
        exit 1
    fi
    mkdir "$target"
    for file in "${inherited[@]}"; do
        cp "$file" "$target/nginx-$version-${file##*/nginx-"$source"-}"
    done
    for file in "$port"/*; do
        name=${file##*/}
        case $name in
            base) ;;
            mirror-tarballs.patch)
                if [[ $(git apply --numstat "$file" | cut -f3) != util/mirror-tarballs ]]; then
                    echo "A port recipe may change only util/mirror-tarballs" >&2
                    exit 1
                fi
                git apply "$file"
                ;;
            nginx-"$version"-*.patch)
                if [[ ! -f $target/$name ]]; then
                    echo "Unknown upstream patch in nginx $version port: $name" >&2
                    exit 1
                fi
                cp "$file" "$target/$name"
                ;;
            *) echo "Unknown file in nginx $version port: $name" >&2; exit 1 ;;
        esac
    done
    # Only the ported nginx sources require exact context. Other components in
    # the same mirror-tarballs process retain the upstream patch defaults.
    mkdir -p work/nginx-port-bin
    cat > work/nginx-port-bin/patch <<EOF
#!/usr/bin/env bash
case \$PWD/ in
    $(printf '%q' "$root/openresty-$bundle/bundle/nginx-$version")/*) set -- --batch --forward --fuzz=0 "\$@" ;;
esac
exec $(printf '%q' "$(type -P patch)") "\$@"
EOF
    chmod +x work/nginx-port-bin/patch
fi
# Keep the vendor header revision stable for the source checksum; the final
# binary and archive use the complete local bundle version.
cat > util/ver <<EOF
#!/bin/sh
main_ver=$version
minor_ver=$vendor_revision
version=$bundle
printf '%s\n' "\$version"
EOF
mkdir -p work
# This packaging helper normally uploads its output. The bundle uses only the
# local archive; get-tarball will find it in work/ before attempting a download.
NGINX_REPO="$nginx_repo" SCP_BIN=true ./util/repack-nginx-for-openresty "$version" "work/nginx-$version.tar.gz" >work/repack-nginx.log
