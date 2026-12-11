#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == -V ]]
echo 'nginx version: test'
printf 'configure arguments: '
if [[ "${MOCK_NO_MODULES:-0}" != 1 ]]; then
    printf -- "--add-module='%s/a' --add-dynamic-module='%s/b' " \
        "$MOCK_MODULE_ROOT" "$MOCK_MODULE_ROOT"
    printf -- "--add-module='%s/empty' " "$MOCK_MODULE_ROOT"
    if [[ "${MOCK_CACHE_MODULE:-0}" == 1 ]]; then
        printf -- "--add-module='%s/ngx_http_cache_purge_module' " "$MOCK_MODULE_ROOT"
    fi
    if [[ "${MOCK_FILTER_MODULES:-0}" == 1 ]]; then
        printf -- "--add-module='%s/ngx_http_grpc_filter_module' " "$MOCK_MODULE_ROOT"
        printf -- "--add-module='%s/ngx_http_proxy_filter_module' " "$MOCK_MODULE_ROOT"
    fi
    if [[ "${MOCK_LUA_CONFIG_MODULE:-0}" == 1 ]]; then
        printf -- "--add-module='%s/ngx_lua_config_module' " "$MOCK_MODULE_ROOT"
    fi
    if [[ "${MOCK_REDIRECT_MODULE:-0}" == 1 ]]; then
        printf -- "--add-module='%s/ngx_http_extra_variables_module' " "$MOCK_MODULE_ROOT"
        printf -- "--add-module='%s/ngx_http_proxy_redirect_follow_module' " "$MOCK_MODULE_ROOT"
    fi
    if [[ "${MOCK_HEADERS_MODULE:-0}" == 1 ]]; then
        printf -- "--add-module='%s/ngx_http_headers_control_module' " "$MOCK_MODULE_ROOT"
    fi
    if [[ "${MOCK_COMPRESSION_MODULE:-0}" == 1 ]]; then
        printf -- "--add-module='%s/ngx_http_compression_module' " "$MOCK_MODULE_ROOT"
        printf -- '--without-http_gzip_module '
    fi
    if [[ "${MOCK_LEGACY_MODULES:-0}" == 1 ]]; then
        printf -- "--add-module='%s/ngx_stream_log_set_module' " "$MOCK_MODULE_ROOT"
    fi
fi
if [[ "${MOCK_EXPR:-0}" == 1 ]]; then
    printf -- '--add-module=/dependency/ngx_expr_module '
fi
if [[ "${MOCK_MISSING_MODULE:-0}" == 1 ]]; then
    printf -- "--add-module='%s/missing' " "$MOCK_MODULE_ROOT"
fi
echo
