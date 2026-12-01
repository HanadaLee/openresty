#!/bin/sh
set -eu

url=$1
file=${url##*/}

fetch() {
    curl --fail --silent --show-error --location --remove-on-error \
        --output "$file" --write-out '%{http_code}' "$1"
}

if status=$(fetch "$url"); then
    exit 0
else
    rc=$?
fi

case "$status:$url" in
    618:https://github.com/*)
        if [ -n "${RESTY_RELEASE_FALLBACK:-}" ]; then
            echo "Retrying $file via $RESTY_RELEASE_FALLBACK after HTTP 618" >&2
            fetch "https://$RESTY_RELEASE_FALLBACK/${url#https://github.com/}" >/dev/null
            exit 0
        fi
        ;;
esac

exit "$rc"
