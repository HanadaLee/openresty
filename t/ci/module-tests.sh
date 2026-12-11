#!/usr/bin/env bash

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository_root="$(cd "$script_dir/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/official/lib" "$work/openresty/lib"
export MOCK_MODULE_ROOT="$work/modules with spaces"
export MOCK_MODULE_CALLS="$work/calls"
export TEST_MODULE_OUTPUT="$work/reports"
export NGINX_TESTS_ROOT="$work/official"
export TEST_NGINX_ROOT="$work/openresty"
export TEST_NGINX_BINARY="$work/bin/nginx"
export PATH="$work/bin:$PATH"
cp "$script_dir/fixtures/module-nginx.sh" "$TEST_NGINX_BINARY"
cp "$script_dir/fixtures/module-prove.sh" "$work/bin/prove"
chmod +x "$TEST_NGINX_BINARY" "$work/bin/prove"
for module in a b unbuilt; do
    mkdir -p "$MOCK_MODULE_ROOT/$module/t/fixtures"
    touch "$MOCK_MODULE_ROOT/$module/t/fixtures/marker"
    printf 'use Test::Nginx;\n' > "$MOCK_MODULE_ROOT/$module/t/official.t"
done
mkdir -p "$MOCK_MODULE_ROOT/a/t/nested" "$MOCK_MODULE_ROOT/empty"
printf 'use Test::Nginx::Socket::Lua;\n' > "$MOCK_MODULE_ROOT/a/t/nested/socket.t"

run() {
    : > "$MOCK_MODULE_CALLS"
    bash "$repository_root/util/run-module-tests.sh" "$MOCK_MODULE_ROOT" \
        > "$work/output" 2>&1
}

run
grep -Fxq 'Module tests: 3 suites, 3 files' "$work/output"
[[ "$(wc -l < "$MOCK_MODULE_CALLS")" -eq 3 ]]
! grep -q '^unbuilt|' "$MOCK_MODULE_CALLS"
echo 'PASS: built modules, nested tests, fixtures and separate Perl harnesses'

mkdir -p "$TEST_NGINX_ROOT/lib/Test/Nginx"
cat > "$TEST_NGINX_ROOT/lib/Test/Nginx/Util.pm" <<'PERL'
package Test::Nginx::Util;
our @BlockPreprocessors;
sub add_block_preprocessor (&) { push @BlockPreprocessors, shift; }
1;
PERL
PERL5LIB="$TEST_NGINX_ROOT/lib:$TEST_MODULE_OUTPUT" \
    perl -MRestyModuleTestConfig -e '
        my $filter = $Test::Nginx::Util::FilterHttpConfig;
        die "missing hash capacity\n" unless
            $filter->("server {}\n") eq "variables_hash_max_size 8192;\nserver {}\n";
        my $config = "  variables_hash_max_size 16384;\nserver {}\n";
        die "explicit hash capacity changed\n" unless $filter->($config) eq $config;
    '
echo 'PASS: integrated HTTP variable hash capacity preserves explicit settings'

for module in ngx_http_grpc_filter_module ngx_http_proxy_filter_module; do
    mkdir -p "$MOCK_MODULE_ROOT/$module/t/fixtures"
    touch "$MOCK_MODULE_ROOT/$module/t/fixtures/marker"
    printf 'use Test::Nginx;\n' > "$MOCK_MODULE_ROOT/$module/t/filter.t"
done
export MOCK_FILTER_MODULES=1
run
grep -Fxq 'Module tests: 3 suites, 3 files' "$work/output"
for module in ngx_http_grpc_filter_module ngx_http_proxy_filter_module; do
    grep -Fxq "SKIP: $module (tested by its own GitHub Actions workflow)" "$work/output"
    ! grep -q "^$module|" "$MOCK_MODULE_CALLS"
done
echo 'PASS: filter framework tests run only in their own repository CI'
unset MOCK_FILTER_MODULES

module=ngx_http_proxy_redirect_follow_module
mkdir -p "$MOCK_MODULE_ROOT/$module/t/fixtures"
touch "$MOCK_MODULE_ROOT/$module/t/fixtures/marker"
printf 'use Test::Nginx;\n' > "$MOCK_MODULE_ROOT/$module/t/redirect_follow.t"
extra=ngx_http_extra_variables_module
mkdir -p "$MOCK_MODULE_ROOT/$extra/t/fixtures"
touch "$MOCK_MODULE_ROOT/$extra/t/fixtures/marker"
printf 'use Test::Nginx;\n' > "$MOCK_MODULE_ROOT/$extra/t/upstream_ssl.t"
MOCK_REDIRECT_MODULE=1 MOCK_EXPR=1 MOCK_EXPECT_EXPR=1 run
grep -Fxq "$module|redirect_follow.t" "$MOCK_MODULE_CALLS"
grep -Fxq "$extra|upstream_ssl.t" "$MOCK_MODULE_CALLS"
echo 'PASS: redirect tests exercise the features built into the image'

module=ngx_http_headers_control_module
mkdir -p "$MOCK_MODULE_ROOT/$module/t/fixtures"
touch "$MOCK_MODULE_ROOT/$module/t/fixtures/marker"
for test in eval sanity; do
    printf 'use Test::Nginx::Socket;\n' > "$MOCK_MODULE_ROOT/$module/t/$test.t"
done
export MOCK_HEADERS_MODULE=1
run
grep -Fxq 'Module tests: 4 suites, 4 files' "$work/output"
grep -Fxq "$module|sanity.t" "$MOCK_MODULE_CALLS"
! grep -Fxq "$module|eval.t" "$MOCK_MODULE_CALLS"
grep -Fxq "SKIP: $module/t/eval.t (requires nginx-eval-module, tested by its own GitHub Actions workflow)" "$work/output"
echo 'PASS: tests requiring extra nginx modules are excluded without skipping compatible tests'
unset MOCK_HEADERS_MODULE

module=ngx_lua_config_module
mkdir -p "$MOCK_MODULE_ROOT/$module/t/fixtures"
touch "$MOCK_MODULE_ROOT/$module/t/fixtures/marker"
for test in ffi parse sanity; do
    printf 'use Test::More;\n' > "$MOCK_MODULE_ROOT/$module/t/$test.t"
done
export MOCK_LUA_CONFIG_MODULE=1
run
grep -Fxq "SKIP: $module/t/parse.t (requires ngx_lua_config_parse_test_module)" "$work/output"
grep -Fxq "$module|ffi.t" "$MOCK_MODULE_CALLS"
grep -Fxq "$module|sanity.t" "$MOCK_MODULE_CALLS"
grep -Fxq $'ngx_lua_config_module\tofficial\t2\t0' "$TEST_MODULE_OUTPUT/results.tsv"
echo 'PASS: Lua configuration regressions run without the parser test module'
unset MOCK_LUA_CONFIG_MODULE

export MOCK_EXPR=1 MOCK_EXPECT_EXPR=1
run
echo 'PASS: both harnesses select expr tests from the built nginx configuration'
unset MOCK_EXPR MOCK_EXPECT_EXPR
export TEST_NGINX_EXPR=1 NGX_STAT_CONDITION=1
run
echo 'PASS: a non-expr binary does not inherit expr test flags from the caller'
unset TEST_NGINX_EXPR NGX_STAT_CONDITION

module=ngx_stream_log_set_module
mkdir -p "$MOCK_MODULE_ROOT/$module/t/fixtures"
touch "$MOCK_MODULE_ROOT/$module/t/fixtures/marker"
for test in log_set log_set_legacy; do
    printf 'use Test::Nginx;\n' > "$MOCK_MODULE_ROOT/$module/t/$test.t"
done
export MOCK_LEGACY_MODULES=1 MOCK_EXPR=1 MOCK_EXPECT_EXPR=1
run
grep -Fxq 'Module tests: 4 suites, 4 files' "$work/output"
grep -Fxq "$module|log_set.t" "$MOCK_MODULE_CALLS"
! grep -Fxq "$module|log_set_legacy.t" "$MOCK_MODULE_CALLS"
grep -Fxq "SKIP: $module/t/log_set_legacy.t (requires a build without ngx_expr_module)" "$work/output"
unset MOCK_EXPR MOCK_EXPECT_EXPR
run
grep -Fxq 'Module tests: 4 suites, 5 files' "$work/output"
grep -Fxq "$module|log_set_legacy.t" "$MOCK_MODULE_CALLS"
echo 'PASS: legacy-only suites are selected according to the built nginx configuration'
unset MOCK_LEGACY_MODULES

export MOCK_FAIL_MODULE=a MOCK_FAIL_CODE=17
if run; then
    echo 'FAIL: a failed module suite was accepted' >&2
    exit 1
fi
grep -Fxq 'b|official.t' "$MOCK_MODULE_CALLS"
grep -Fxq 'a|socket.t' "$MOCK_MODULE_CALLS"
grep -Fxq $'a\tofficial\t1\t17' "$TEST_MODULE_OUTPUT/results.tsv"
echo 'PASS: failures propagate without skipping later suites'
unset MOCK_FAIL_MODULE MOCK_FAIL_CODE

export MOCK_MISSING_MODULE=1
if run; then
    echo 'FAIL: missing built module sources were accepted' >&2
    exit 1
fi
grep -q 'Missing built module source:' "$work/output"
echo 'PASS: missing source checkout fails'
unset MOCK_MISSING_MODULE

export MOCK_NO_MODULES=1
if run; then
    echo 'FAIL: zero discovered tests was accepted' >&2
    exit 1
fi
grep -q 'No module tests were found' "$work/output"
echo 'PASS: an empty test selection fails'
unset MOCK_NO_MODULES

export NGINX_SOURCE="$work/nginx source"
mkdir -p "$NGINX_SOURCE/objs" "$NGINX_SOURCE/src/core" "$work/extension headers"
printf 'ALL_INCS = -I src/core \\\n\t-I "%s"\n\n' "$work/extension headers" \
    > "$NGINX_SOURCE/objs/Makefile"
export MOCK_EXPECT_INCLUDES="$NGINX_SOURCE/src/core:$work/extension headers"
run
echo 'PASS: native fixtures use the configured build header paths'

module=ngx_http_compression_module
mkdir -p "$MOCK_MODULE_ROOT/$module/t/fixtures"
touch "$MOCK_MODULE_ROOT/$module/t/fixtures/marker"
printf 'use Test::Nginx;\n' > "$MOCK_MODULE_ROOT/$module/t/compression.t"
cat > "$NGINX_SOURCE/objs/ngx_auto_config.h" <<'HEADER'
#define NGX_HTTP_COMPRESSION_HAVE_BROTLI 1
#define NGX_HTTP_COMPRESSION_HAVE_ZSTD 1
#define NGX_HTTP_COMPRESSION_HAVE_BROTLI_DECODER 1
#define NGX_HTTP_COMPRESSION_HAVE_ZSTD_DECODER 1
#define NGX_HTTP_COMPRESSION_HAVE_ZSTD_TARGET_BLOCK_SIZE 1
HEADER
export MOCK_COMPRESSION_MODULE=1
export MOCK_EXPECT_ENCODINGS='gzip deflate br zstd'
export MOCK_EXPECT_DECODINGS='gzip deflate br zstd'
export MOCK_EXPECT_BLOCK_SIZE=1
run
grep -Fxq "$module|compression.t" "$MOCK_MODULE_CALLS"
TEST_NGINX_COMPRESSION=1 PERL5LIB="$TEST_NGINX_ROOT/lib:$TEST_MODULE_OUTPUT" \
    perl -MRestyModuleTestConfig -e '
        package Block;
        sub config { $_[0]->{config} }
        sub http_config { undef }
        sub server_config { undef }
        sub set_value { $_[0]->{$_[1]} = $_[2] }
        package main;
        my $block = bless { config => "gzip on;\ngzip_min_length 1;\ngzip_types text/plain;\n" }, "Block";
        my $filter = $Test::Nginx::Util::BlockPreprocessors[0];
        die "missing compression adapter\n" unless $filter;
        $filter->($block);
        die "legacy compression directives remain\n" unless $block->{config} eq
            "compression on;\ncompression_min_length 1;\ncompression_types text/plain;\n";
    '
printf '#define NGX_HTTP_COMPRESSION_HAVE_BROTLI_DECODER 1\n' \
    > "$NGINX_SOURCE/objs/ngx_auto_config.h"
export MOCK_EXPECT_ENCODINGS='gzip deflate'
export MOCK_EXPECT_DECODINGS='gzip deflate br'
export MOCK_EXPECT_BLOCK_SIZE=0
run
echo 'PASS: compression tests follow the configured encoders, decoders and native gzip availability'
unset MOCK_COMPRESSION_MODULE MOCK_EXPECT_ENCODINGS MOCK_EXPECT_DECODINGS MOCK_EXPECT_BLOCK_SIZE

module=ngx_http_cache_purge_module
mkdir -p "$MOCK_MODULE_ROOT/$module/t"
for script in key_runtime native_propagation_runtime; do
    cat > "$MOCK_MODULE_ROOT/$module/t/$script.py" <<'PYTHON'
import os
from pathlib import Path
import sys

name = Path(sys.argv[0]).name
with open(os.environ['MOCK_MODULE_CALLS'], 'a') as log:
    log.write(name + '\n')
if os.environ.get('MOCK_FAIL_SCRIPT') == name:
    raise SystemExit(19)
PYTHON
done
export MOCK_CACHE_MODULE=1
run
grep -Fxq $'ngx_http_cache_purge_module\tpython\t3\t0' "$TEST_MODULE_OUTPUT/results.tsv"
[[ "$(grep -c '^native_propagation_runtime.py$' "$MOCK_MODULE_CALLS")" -eq 2 ]]
export MOCK_FAIL_SCRIPT=key_runtime.py
if run; then
    echo 'FAIL: a failed cache key check was accepted' >&2
    exit 1
fi
grep -Fxq $'ngx_http_cache_purge_module\tpython\t3\t19' "$TEST_MODULE_OUTPUT/results.tsv"
! grep -q '^native_propagation_runtime.py$' "$MOCK_MODULE_CALLS"
unset MOCK_CACHE_MODULE MOCK_FAIL_SCRIPT
echo 'PASS: cache module checks fail immediately and preserve their exit status'
