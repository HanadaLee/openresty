#!/usr/bin/env bash

set -euo pipefail

mode="${1:-}"
image="${2:-}"

if [[ "$mode" != "debug" && "$mode" != "production" ]] || [[ -z "$image" ]]; then
    echo "Usage: $0 <debug|production> <image>" >&2
    exit 2
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository_root="$(cd "$script_dir/../.." && pwd)"
source "$script_dir/test-run.sh"
init_test_run "verify-$mode"
run_test_phase nginx-version docker run --rm "$image" /usr/local/openresty/sbin/nginx -V
nginx_version="$(cat "$test_output/nginx-version.log")"

run_test_phase runtime-libraries docker run --rm "$image" \
    sh -c 'ldd /usr/local/openresty/lib/libvips.so.42'
vips_dependencies="$(cat "$test_output/runtime-libraries.log")"

run_test_phase nginx-libraries docker run --rm "$image" \
    sh -c 'ldd /usr/local/openresty/sbin/nginx'
nginx_dependencies="$(cat "$test_output/nginx-libraries.log")"

validate_image() {
    local expected label
    expected="$(bash "$script_dir/../openresty-version.sh" "$repository_root/Dockerfile")" || return 1
    label="$(docker image inspect --format '{{ index .Config.Labels "resty_version" }}' "$image")" || return 1
    if [[ $label != "$expected" ]] || ! grep -Fxq "nginx version: openresty/$expected" <<< "$nginx_version"; then
        echo "Expected image label and nginx version to match $expected (label: $label)" >&2
        return 1
    fi

    if grep -Fq 'not found' <<< "$nginx_dependencies" \
        || ! grep -Fq 'librocksdb.so' <<< "$nginx_dependencies"; then
        echo "nginx has missing cache-index runtime dependencies" >&2
        return 1
    fi

    if grep -Fq 'not found' <<< "$vips_dependencies"; then
        echo "libvips has unresolved runtime dependencies" >&2
        return 1
    fi

    for dependency in \
        libMagickCore-7.Q16.so.10 \
        libOpenEXR-3_1.so.30 \
        libheif.so.1 \
        libhwy.so.1 \
        libjxl.so.0.11 \
        libpoppler-glib.so.8 \
        librsvg-2.so.2 \
        libspng.so.0
    do
        if ! grep -Fq "$dependency =>" <<< "$vips_dependencies"; then
            echo "libvips is missing expected dependency: $dependency" >&2
            return 1
        fi
    done

    if [[ "$mode" == "debug" ]]; then
        if ! grep -Fq -- '--with-debug' <<< "$nginx_version"; then
            echo "Debug image does not contain --with-debug" >&2
            return 1
        fi
    elif grep -Fq -- '--with-debug' <<< "$nginx_version"; then
        echo "Production image unexpectedly contains --with-debug" >&2
        return 1
    fi
}
run_test_phase validate-image validate_image
run_test_phase ldap-runtime docker run --rm --network none "$image" /usr/local/openresty/bin/resty -e '
    assert(require("resty.ldap").ldap_authenticate)
    assert(require("resty.ldap.protocol").simple_bind_request("cn=ci", "fixture"))
'
expected_libmaxminddb="$(sed -nE 's/^ARG RESTY_LIBMAXMINDDB_VERSION="([^"]+)"$/\1/p' "$repository_root/Dockerfile" | head -n 1)"
run_test_phase maxminddb-runtime docker run --rm --network none \
    -e "EXPECTED_LIBMAXMINDDB=${expected_libmaxminddb}" "$image" sh -ec '
        if [ -n "$(find /usr/local/openresty/luajit -name "libmaxminddb.so*")" ]; then
            echo "Unexpected duplicate libmaxminddb under /usr/local/openresty/luajit" >&2
            exit 1
        fi
        /usr/local/openresty/bin/resty -e '\''
            local ffi = require("ffi")
            local geo = require("resty.maxminddb")
            assert(geo._VERSION)
            local lib = ffi.load("libmaxminddb")
            local ver = ffi.string(lib.MMDB_lib_version())
            local expected = os.getenv("EXPECTED_LIBMAXMINDDB")
            assert(expected and #expected > 0, "missing EXPECTED_LIBMAXMINDDB")
            assert(ver == expected, "expected libmaxminddb " .. expected .. ", got " .. ver)
        '\''
    '
run_test_phase saml-runtime docker run --rm --network none \
    -v "$repository_root/t/ci/saml-runtime.lua:/tmp/saml-ci.lua:ro" "$image" sh -ec '
        rocks=/usr/local/openresty/luajit/bin/luarocks
        if "$rocks" show api7-lua-resty-http >/dev/null 2>&1; then exit 1; fi
        openssl req -config /dev/null -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=saml-ci \
            -keyout /tmp/saml-ci.key -out /tmp/saml-ci.crt 2>/dev/null
        /usr/local/openresty/bin/resty -l saml /tmp/saml-ci.lua
    '
run_test_phase default-config docker run --rm "$image" /usr/local/openresty/sbin/nginx -t
