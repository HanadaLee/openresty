#!/usr/bin/env bash

set -euo pipefail

: "${TEST_NGINX_BINARY:?TEST_NGINX_BINARY must point to the built nginx binary}"
: "${TEST_NGINX_ROOT:?TEST_NGINX_ROOT must point to the test-nginx checkout}"
: "${NGINX_TESTS_ROOT:?NGINX_TESTS_ROOT must point to the nginx-tests checkout}"

module_root="$(cd "${1:-/build/modules}" && pwd)"
export TEST_NGINX_BINARY
export TEST_NGINX_RESTY_LUALIB="${TEST_NGINX_RESTY_LUALIB:-/usr/local/openresty/lualib}"
export OPENSSL_CONF="${OPENSSL_CONF:-/etc/ssl/openssl.cnf}"
export PATH="$(dirname "$TEST_NGINX_BINARY"):/usr/local/openresty/bin:/usr/local/openresty/luajit/bin:$PATH"

if [[ -n "${NGINX_SOURCE:-}" ]]; then
    export NGINX_BUILD_DIR="${NGINX_BUILD_DIR:-$NGINX_SOURCE/objs}"
    # Native .t tests compile small fixtures against the configured nginx tree.
    # Include extension headers from that build as well as the core headers.
    C_INCLUDE_PATH="$(perl -0777 -MText::ParseWords=shellwords -MCwd=abs_path -e '
        my ($source, $makefile) = @ARGV;
        open my $fh, "<", $makefile or die "$makefile: $!";
        my $text = <$fh>;
        my ($flags) = $text =~ /^ALL_INCS = (.*?)(?:\n\n|\z)/ms;
        die "ALL_INCS not found in $makefile" unless defined $flags;
        $flags =~ s/\\\n/ /g;
        my @args = shellwords($flags);
        my @paths;
        while (@args) {
            my $arg = shift @args;
            next unless $arg =~ s/^-I//;
            $arg = shift @args unless length $arg;
            next unless defined $arg;
            $arg =~ s/^-I//;
            $arg = "$source/$arg" unless $arg =~ m{^/};
            push @paths, abs_path($arg) if -d $arg;
        }
        print join ":", @paths;
    ' "$NGINX_SOURCE" "$NGINX_BUILD_DIR/Makefile")"
    export C_INCLUDE_PATH
fi

nginx_config="$("$TEST_NGINX_BINARY" -V 2>&1)"
export TEST_NGINX_COMPRESSION=0
if [[ "$nginx_config" == *"/ngx_http_compression_module"* \
      && "$nginx_config" == *--without-http_gzip_module* ]]; then
    export TEST_NGINX_COMPRESSION=1
fi
if [[ "$nginx_config" == *"/ngx_expr_module"* ]]; then
    export TEST_NGINX_EXPR=1 NGX_STAT_CONDITION=1
else
    export TEST_NGINX_EXPR=0 NGX_STAT_CONDITION=0
fi
# Parse quoted configure arguments without evaluating them as shell code.
module_list="$(printf '%s\n' "$nginx_config" | perl -MText::ParseWords=shellwords -ne '
    next unless s/^configure arguments: //;
    for (shellwords($_)) {
        print "$1\n" if /^--add-(?:dynamic-)?module=(.+)$/;
    }
' | sort -u)"

status=0
suites=0
files=0
output="${TEST_MODULE_OUTPUT:-$(mktemp -d)}"
mkdir -p "$output"
printf 'module\tframework\tfiles\texit_code\n' > "$output/results.tsv"

# The integrated image registers more variables than an individual module.
cat > "$output/RestyModuleTestConfig.pm" <<'PERL'
package RestyModuleTestConfig;

use strict;
use warnings;
use Test::Nginx::Util ();

$Test::Nginx::Util::FilterHttpConfig = sub {
    my ($config) = @_;
    return $config if $config =~ /^\s*variables_hash_max_size\s/m;
    return "variables_hash_max_size 8192;\n$config";
};

if ($ENV{TEST_NGINX_COMPRESSION}) {
    Test::Nginx::Util::add_block_preprocessor(sub {
        my ($block) = @_;
        my %directives = (
            gzip => 'compression',
            gzip_min_length => 'compression_min_length',
            gzip_types => 'compression_types',
        );
        for my $section (qw/config http_config server_config/) {
            my $config = $block->$section;
            next unless defined $config;
            $config =~ s/^(\h*)(gzip(?:_min_length|_types)?)(\h+)/$1$directives{$2}$3/gm;
            $block->set_value($section, $config);
        }
    });
}

1;
PERL

while IFS= read -r module_dir; do
    # Bundled OpenResty modules and dependency submodules are not standalone
    # repositories under this root. Only test modules compiled into this image.
    [[ "$module_dir" == "$module_root/"* ]] || continue
    name="$(basename "$module_dir")"
    case "$name" in
        ngx_http_grpc_filter_module|ngx_http_proxy_filter_module)
            # Their repository CI builds the required test consumer modules.
            echo "SKIP: $name (tested by its own GitHub Actions workflow)"
            continue
            ;;
    esac
    if [[ ! -d "$module_dir" ]]; then
        echo "Missing built module source: $module_dir" >&2
        status=1
        continue
    fi
    if [[ ! -d "$module_dir/t" ]]; then
        echo "No t directory: $name"
        continue
    fi

    if [[ "$name" == ngx_http_cache_purge_module ]]; then
        suites=$((suites + 1))
        files=$((files + 3))
        results="$output/$name-python"
        mkdir -p "$results"
        flags=()
        if [[ "$TEST_NGINX_EXPR" == 1 ]]; then flags+=(--expr); fi
        if (
            set -e
            export OPENSSL_CONF="${OPENSSL_CONF:-/etc/ssl/openssl.cnf}"
            python3 "$module_dir/t/key_runtime.py" \
                --binary "$TEST_NGINX_BINARY" "${flags[@]}" \
                --output "$results/key.json" || exit $?
            python3 "$module_dir/t/native_propagation_runtime.py" \
                --binary "$TEST_NGINX_BINARY" "${flags[@]}" --framework --state \
                --output "$results/propagation.json" || exit $?
            python3 "$module_dir/t/native_propagation_runtime.py" \
                --binary "$TEST_NGINX_BINARY" "${flags[@]}" --framework \
                --tls --streaming --custom-headers \
                --output "$results/streaming.json" || exit $?
        ) > "$results/runtime.log" 2>&1; then
            printf '%s\tpython\t3\t0\n' "$name" >> "$output/results.tsv"
            echo "PASS: $name (python)"
        else
            suite_rc=$?
            cat "$results/runtime.log" >&2
            printf '%s\tpython\t3\t%s\n' "$name" "$suite_rc" >> "$output/results.tsv"
            echo "FAIL: $name (python)" >&2
            status=1
        fi
        continue
    fi

    official=()
    openresty=()
    while IFS= read -r -d '' test; do
        case "$name/${test#"$module_dir"/}" in
            */t/*_legacy.t)
                # Module repositories reserve these suites for non-EXPR builds.
                if [[ "$TEST_NGINX_EXPR" == 1 ]]; then
                    echo "SKIP: $name/${test#"$module_dir"/} (requires a build without ngx_expr_module)"
                    continue
                fi
                ;;
            ngx_lua_config_module/t/parse.t)
                # Only the standalone module CI compiles the parser test directive.
                echo "SKIP: $name/t/parse.t (requires ngx_lua_config_parse_test_module)"
                continue
                ;;
            ngx_http_headers_control_module/t/eval.t)
                # nginx-eval-module is only built by this module's own CI.
                echo "SKIP: $name/t/eval.t (requires nginx-eval-module, tested by its own GitHub Actions workflow)"
                continue
                ;;
        esac
        if grep -Eq '^[[:space:]]*(use|require)[[:space:]]+Test::Nginx::(Socket|LWP)' "$test"; then
            openresty+=("$test")
        else
            official+=("$test")
        fi
    done < <(find "$module_dir/t" -type d -name servroot -prune -o \
        -type f -name '*.t' -print0 | sort -z)

    for framework in official openresty; do
        if [[ "$framework" == official ]]; then
            tests=("${official[@]}")
            harness="$NGINX_TESTS_ROOT"
        else
            tests=("${openresty[@]}")
            harness="$TEST_NGINX_ROOT"
        fi
        ((${#tests[@]})) || continue
        suites=$((suites + 1))
        files=$((files + ${#tests[@]}))
        echo "::group::$name ($framework, ${#tests[@]} files)"
        mkdir -p "$output/$name-$framework/tmp"
        if (
            cd "$module_dir" || exit 1
            # Keep the repository, fixtures and helper libraries together.
            # The two incompatible Test::Nginx implementations stay isolated.
            export PERL5LIB="$harness/lib:$module_dir/t/lib:$module_dir/lib"
            export TMPDIR="$output/$name-$framework/tmp" TEST_NGINX_LEAVE=1
            if [[ "$(id -u)" == 0 ]]; then
                export TEST_NGINX_GLOBALS="${TEST_NGINX_GLOBALS:-user root;}"
            fi
            if [[ "$framework" == official ]]; then
                export NGINX_TESTS="$NGINX_TESTS_ROOT"
            else
                export PERL5LIB="$PERL5LIB:$output"
                export PERL5OPT="${PERL5OPT:+$PERL5OPT }-MRestyModuleTestConfig"
            fi
            if [[ "$name" == ngx_http_extra_variables_module ]]; then
                export TEST_NGINX_PROXY_DYNAMIC=1
            fi
            if [[ "$name" == ngx_http_proxy_redirect_follow_module ]]; then
                export TEST_NGINX_EXT_SLICE=1 TEST_NGINX_FOLLOW_DYNAMIC=1
                export TEST_NGINX_FOLLOW_EXPR="$TEST_NGINX_EXPR"
                export TEST_NGINX_FOLLOW_SSL_WHEN="$TEST_NGINX_EXPR"
                export TEST_NGINX_FOLLOW_HEADERS_CONTROL="$TEST_NGINX_EXPR"
            fi
            if [[ "$name" == ngx_http_compression_module ]]; then
                auto_config="${NGINX_BUILD_DIR:?}/ngx_auto_config.h"
                [[ -r "$auto_config" ]] || exit 1
                export TEST_NGINX_OPENRESTY=1
                export TEST_NGINX_GZIP=1
                if [[ "$nginx_config" == *--without-http_gzip_module* ]]; then
                    export TEST_NGINX_GZIP=0
                fi
                encodings=(gzip deflate)
                decodings=(gzip deflate)
                for codec in BROTLI ZSTD; do
                    encoding="${codec,,}"
                    if [[ "$codec" == BROTLI ]]; then encoding=br; fi
                    if grep -Eq "^#define NGX_HTTP_COMPRESSION_HAVE_${codec}[[:space:]]+1$" "$auto_config"; then
                        encodings+=("$encoding")
                    fi
                    if grep -Eq "^#define NGX_HTTP_COMPRESSION_HAVE_${codec}_DECODER[[:space:]]+1$" "$auto_config"; then
                        decodings+=("$encoding")
                    fi
                done
                export TEST_NGINX_COMPRESSION_ENCODINGS="${encodings[*]}"
                export TEST_NGINX_DECOMPRESSION_ENCODINGS="${decodings[*]}"
                export TEST_NGINX_ZSTD_TARGET_BLOCK_SIZE=0
                if grep -Eq '^#define NGX_HTTP_COMPRESSION_HAVE_ZSTD_TARGET_BLOCK_SIZE[[:space:]]+1$' "$auto_config"; then
                    export TEST_NGINX_ZSTD_TARGET_BLOCK_SIZE=1
                fi
            fi
            timeout "${TEST_MODULE_TIMEOUT:-600}" prove -v "${tests[@]}"
        ) 2>&1 | tee "$output/$name-$framework/prove.log"; then
            printf '%s\t%s\t%s\t0\n' "$name" "$framework" "${#tests[@]}" >> "$output/results.tsv"
            echo "PASS: $name ($framework)"
        else
            suite_codes=("${PIPESTATUS[@]}")
            suite_rc="${suite_codes[0]}"
            if ((suite_rc == 0)); then suite_rc="${suite_codes[1]}"; fi
            printf '%s\t%s\t%s\t%s\n' "$name" "$framework" "${#tests[@]}" "$suite_rc" >> "$output/results.tsv"
            echo "FAIL: $name ($framework)" >&2
            status=1
        fi
        if [[ -d "$module_dir/t/servroot" ]]; then
            cp -a "$module_dir/t/servroot" "$output/$name-$framework/servroot"
        fi
        echo '::endgroup::'
    done
done <<< "$module_list"

echo "Module tests: $suites suites, $files files"
if ((suites == 0)); then
    echo 'No module tests were found for this binary' >&2
    exit 1
fi
exit "$status"
