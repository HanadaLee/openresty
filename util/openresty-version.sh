#!/usr/bin/env bash
set -euo pipefail

dockerfile=${1:-Dockerfile}

read_arg() {
    sed -nE "s/^ARG $1=(\"([^\"]+)\"|([0-9]+))[[:space:]]*$/\\2\\3/p" "$dockerfile"
}

nginx=$(read_arg RESTY_NGINX_VERSION)
major=$(read_arg RESTY_MAJOR_VERSION)
release=$(read_arg RESTY_RELEASE_VERSION)
if [[ ! $nginx =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || ! $major =~ ^[0-9]+$ || ! $release =~ ^[0-9]+$ ]]; then
    echo "Invalid or missing version component in $dockerfile" >&2
    exit 1
fi
printf '%s.%s.%s\n' "$nginx" "$major" "$release"
