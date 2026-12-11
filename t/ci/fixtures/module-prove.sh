#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == -v ]]
shift
[[ -f t/fixtures/marker ]]
[[ "${TEST_NGINX_EXPR:-}" == "${MOCK_EXPECT_EXPR:-0}" ]]
[[ "${NGX_STAT_CONDITION:-}" == "${MOCK_EXPECT_EXPR:-0}" ]]
if [[ "$(id -u)" == 0 ]]; then
    [[ "${TEST_NGINX_GLOBALS:-}" == "${MOCK_EXPECT_GLOBALS:-user root;}" ]]
fi
if [[ -n "${MOCK_EXPECT_INCLUDES:-}" ]]; then
    [[ "$C_INCLUDE_PATH" == "$MOCK_EXPECT_INCLUDES" ]]
fi
if [[ "$(basename "$PWD")" == ngx_http_compression_module ]]; then
    [[ "$TEST_NGINX_GZIP" == 0 ]]
    [[ "$TEST_NGINX_COMPRESSION_ENCODINGS" == "$MOCK_EXPECT_ENCODINGS" ]]
    [[ "$TEST_NGINX_DECOMPRESSION_ENCODINGS" == "$MOCK_EXPECT_DECODINGS" ]]
    [[ "$TEST_NGINX_ZSTD_TARGET_BLOCK_SIZE" == "$MOCK_EXPECT_BLOCK_SIZE" ]]
fi
if [[ "$(basename "$PWD")" == ngx_http_extra_variables_module ]]; then
    [[ "$TEST_NGINX_PROXY_DYNAMIC" == 1 ]]
fi
if [[ "$(basename "$PWD")" == ngx_http_proxy_redirect_follow_module ]]; then
    [[ "$TEST_NGINX_EXT_SLICE" == 1 && "$TEST_NGINX_FOLLOW_DYNAMIC" == 1 ]]
    [[ "$TEST_NGINX_FOLLOW_EXPR" == 1 && "$TEST_NGINX_FOLLOW_SSL_WHEN" == 1 ]]
    [[ "$TEST_NGINX_FOLLOW_HEADERS_CONTROL" == 1 && -z "${TEST_NGINX_FOLLOW_FILTER:-}" ]]
fi
for test in "$@"; do
    if grep -q 'Test::Nginx::Socket' "$test"; then
        [[ "$PERL5LIB" == "$TEST_NGINX_ROOT/lib:"* ]]
        [[ "$PERL5LIB" != *"$NGINX_TESTS_ROOT/lib"* ]]
        [[ "$PERL5OPT" == *-MRestyModuleTestConfig* ]]
    else
        [[ "$PERL5LIB" == "$NGINX_TESTS_ROOT/lib:"* ]]
        [[ "$PERL5LIB" != *"$TEST_NGINX_ROOT/lib"* ]]
        [[ "${PERL5OPT:-}" != *-MRestyModuleTestConfig* ]]
    fi
    printf '%s|%s\n' "$(basename "$PWD")" "$(basename "$test")" >> "$MOCK_MODULE_CALLS"
done
if [[ "${MOCK_FAIL_MODULE:-}" == "$(basename "$PWD")" ]]; then
    exit "${MOCK_FAIL_CODE:-1}"
fi
