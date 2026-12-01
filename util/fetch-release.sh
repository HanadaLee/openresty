#!/bin/sh
set -eu

url=$1
file=${url##*/}

fetch() {
    curl --fail --silent --show-error --location --remove-on-error \
        --output "$file" --write-out '%{http_code}' "$1"
}

attempt=0
source=$url
while :; do
    if status=$(fetch "$source"); then
        exit 0
    else
        rc=$?
    fi

    case "$status:$url" in
        618:https://github.com/*) ;;
        *) exit "$rc" ;;
    esac

    [ "$attempt" -lt 4 ] || exit "$rc"
    attempt=$((attempt + 1))
    source=$url
    if [ -n "${RESTY_RELEASE_FALLBACK:-}" ] && [ $((attempt % 2)) -eq 1 ]; then
        source="https://$RESTY_RELEASE_FALLBACK/${url#https://github.com/}"
    fi
    echo "Retrying $file after HTTP 618 (attempt $attempt of 4)" >&2
    sleep "$attempt"
    source="$source?download=$(date +%s)-$attempt"
done
