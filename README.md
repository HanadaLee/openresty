# Name

OpenResty - A High Performance Web Server and CDN Cache Server Based on Nginx and LuaJIT

# Table of Contents

- [Name](#name)
- [Table of Contents](#table-of-contents)
- [Description](#description)
- [Building](#building)
- [Testing](#testing)
- [Components](#components)
  - [Official OpenResty Bundle](#official-openresty-bundle)
  - [Additional Nginx Modules](#additional-nginx-modules)
  - [Additional Lua Libraries](#additional-lua-libraries)
  - [Other Libraries and Components](#other-libraries-and-components)
- [Additional Features](#additional-features)
  - [Resolver](#resolver)
    - [Named DNS server groups](#named-dns-server-groups)
      - [nameserver](#nameserver)
    - [Extended TTL and stale caching](#extended-ttl-and-stale-caching)
      - [resolver](#resolver-1)
    - [Failover and retry controls](#failover-and-retry-controls)
      - [resolver\_next\_nameserver](#resolver_next_nameserver)
      - [resolver\_next\_nameserver\_timeout](#resolver_next_nameserver_timeout)
      - [resolver\_next\_nameserver\_tries](#resolver_next_nameserver_tries)
  - [Lua](#lua)
    - [Extended Lua APIs](#extended-lua-apis)
      - [ngx.resolver](#ngxresolver)
      - [ngx.http](#ngxhttp)
      - [ngx.fs](#ngxfs)
      - [tcpsock:getbytes](#tcpsockgetbytes)
    - [Balancer upstream TLS session cache](#balancer-upstream-tls-session-cache)
      - [balancer\_ssl\_session\_cache](#balancer_ssl_session_cache)
    - [Preaccess phase Lua handlers](#preaccess-phase-lua-handlers)
      - [preaccess\_by\_lua\_block](#preaccess_by_lua_block)
      - [preaccess\_by\_lua\_file](#preaccess_by_lua_file)
      - [preaccess\_by\_lua\_no\_postpone](#preaccess_by_lua_no_postpone)
    - [Stream access phase Lua handlers](#stream-access-phase-lua-handlers)
      - [access\_by\_lua\_block](#access_by_lua_block)
      - [access\_by\_lua\_file](#access_by_lua_file)
      - [access\_by\_lua\_no\_postpone](#access_by_lua_no_postpone)
  - [Core](#core)
    - [Trailing-slash location redirects](#trailing-slash-location-redirects)
      - [auto\_redirect](#auto_redirect)
    - [Accepting HTTP and HTTPS on the same port](#accepting-http-and-https-on-the-same-port)
      - [listen](#listen)
    - [Request ID generation and inheritance](#request-id-generation-and-inheritance)
      - [request\_id\_algorithm](#request_id_algorithm)
      - [request\_id\_header](#request_id_header)
    - [Configurable default error pages](#configurable-default-error-pages)
      - [error\_page\_format](#error_page_format)
      - [error\_page\_field](#error_page_field)
    - [Ignoring invalid Range headers](#ignoring-invalid-range-headers)
      - [ignore\_invalid\_range](#ignore_invalid_range)
    - [Conditional error pages](#conditional-error-pages)
      - [error\_page](#error_page)
    - [Conditional request and not-modified checking](#conditional-request-and-not-modified-checking)
      - [ignore\_if\_unmodified\_since](#ignore_if_unmodified_since)
      - [ignore\_if\_match](#ignore_if_match)
      - [not\_modified\_check](#not_modified_check)
  - [Internal HTTP Client](#internal-http-client)
    - [Internal client servers](#internal-client-servers)
      - [client](#client)
  - [SSL](#ssl)
    - [On-demand certificate loading](#on-demand-certificate-loading)
      - [ssl\_certificate\_load](#ssl_certificate_load)
    - [TLS certificate compression](#tls-certificate-compression)
      - [ssl\_certificate\_compression](#ssl_certificate_compression)
    - [OCSP verification and stapling HTTP clients](#ocsp-verification-and-stapling-http-clients)
      - [ssl\_ocsp\_http\_client](#ssl_ocsp_http_client)
      - [ssl\_stapling\_http\_client](#ssl_stapling_http_client)
    - [Handshake delay and conditional rejection](#handshake-delay-and-conditional-rejection)
      - [ssl\_reject\_handshake](#ssl_reject_handshake)
      - [ssl\_delay\_handshake](#ssl_delay_handshake)
    - [Dynamic TLS record sizing](#dynamic-tls-record-sizing)
      - [ssl\_dynamic\_record](#ssl_dynamic_record)
      - [ssl\_dynamic\_record\_timeout](#ssl_dynamic_record_timeout)
      - [ssl\_dynamic\_record\_low\_size](#ssl_dynamic_record_low_size)
      - [ssl\_dynamic\_record\_high\_size](#ssl_dynamic_record_high_size)
      - [ssl\_dynamic\_record\_threshold](#ssl_dynamic_record_threshold)
    - [SSL handshake timing variables](#ssl-handshake-timing-variables)
  - [Proxy and its friends](#proxy-and-its-friends)
    - [Keepalive for dynamic upstreams](#keepalive-for-dynamic-upstreams)
      - [proxy\_dynamic\_keepalive](#proxy_dynamic_keepalive)
      - [proxy\_dynamic\_keepalive\_requests](#proxy_dynamic_keepalive_requests)
      - [proxy\_dynamic\_keepalive\_time](#proxy_dynamic_keepalive_time)
      - [proxy\_dynamic\_keepalive\_timeout](#proxy_dynamic_keepalive_timeout)
    - [Upstream TLS session reuse and certificate loading](#upstream-tls-session-reuse-and-certificate-loading)
      - [proxy\_ssl\_session\_reuse](#proxy_ssl_session_reuse)
      - [proxy\_ssl\_certificate\_load](#proxy_ssl_certificate_load)
    - [gRPC upstream extensions](#grpc-upstream-extensions)
      - [grpc\_pass](#grpc_pass)
      - [grpc\_method](#grpc_method)
    - [Conditional upstream directives](#conditional-upstream-directives)
    - [Support for inheritance in "proxy\_set\_header" and its friends](#support-for-inheritance-in-proxy_set_header-and-its-friends)
      - [proxy\_set\_header\_inherit](#proxy_set_header_inherit)
      - [fastcgi\_param\_inherit](#fastcgi_param_inherit)
    - [Upstream cookie handling](#upstream-cookie-handling)
      - [proxy\_cookie\_value](#proxy_cookie_value)
      - [proxy\_cookie\_max\_age](#proxy_cookie_max_age)
      - [proxy\_hide\_cookie](#proxy_hide_cookie)
      - [proxy\_cache\_hide\_cookies](#proxy_cache_hide_cookies)
    - [Proxy cache locking](#proxy-cache-locking)
      - [proxy\_cache\_lock\_early\_read](#proxy_cache_lock_early_read)
      - [proxy\_cache\_lock\_expired](#proxy_cache_lock_expired)
      - [proxy\_cache\_lock\_poll\_interval](#proxy_cache_lock_poll_interval)
    - [Persistent cache zones](#persistent-cache-zones)
      - [proxy\_cache\_path](#proxy_cache_path)
    - [Upstream cache control](#upstream-cache-control)
      - [proxy\_ignore\_cache\_control](#proxy_ignore_cache_control)
      - [proxy\_ignore\_headers](#proxy_ignore_headers)
      - [proxy\_cache\_min\_age](#proxy_cache_min_age)
      - [proxy\_cache\_stale\_if\_error](#proxy_cache_stale_if_error)
      - [proxy\_cache\_stale\_while\_revalidate](#proxy_cache_stale_while_revalidate)
      - [proxy\_cache\_methods](#proxy_cache_methods)
      - [proxy\_cache\_types](#proxy_cache_types)
      - [proxy\_cache\_valid](#proxy_cache_valid)
      - [proxy\_cache\_vary](#proxy_cache_vary)
      - [proxy\_cache\_min\_length](#proxy_cache_min_length)
      - [proxy\_cache\_max\_length](#proxy_cache_max_length)
  - [Upstream](#upstream)
    - [Upstream errors](#upstream-errors)
    - [Upstream variables](#upstream-variables)
  - [Slice Filter](#slice-filter)
    - [Conditional slicing and bypass](#conditional-slicing-and-bypass)
      - [slice](#slice)
      - [slice\_size](#slice_size)
      - [slice\_bypass](#slice_bypass)
    - [Slice response validation](#slice-response-validation)
      - [slice\_verify\_etag](#slice_verify_etag)
      - [slice\_verify\_last\_modified](#slice_verify_last_modified)
    - [Slice errors](#slice-errors)
  - [Sub Filter](#sub-filter)
    - [Conditional response substitution](#conditional-response-substitution)
      - [sub\_filter](#sub_filter)
  - [Real IP](#real-ip)
    - [Configuring real client IP with multiple request headers](#configuring-real-client-ip-with-multiple-request-headers)
      - [real\_ip\_header](#real_ip_header)
  - [Rewrite](#rewrite)
    - [Extended conditional expressions](#extended-conditional-expressions)
      - [if](#if)
    - [Conditional branching and named jumps](#conditional-branching-and-named-jumps)
      - [elif](#elif)
      - [else](#else)
      - [goto](#goto)
  - [Access Log](#access-log)
    - [Conditional and sampled access logging](#conditional-and-sampled-access-logging)
      - [access\_log](#access_log)
  - [ModSecurity](#modsecurity)
    - [Conditional ModSecurity bypass](#conditional-modsecurity-bypass)
      - [modsecurity\_bypass](#modsecurity_bypass)
- [Copyright \& License](#copyright--license)

# Description

OpenResty is a full-fledged web application server by bundling the standard nginx core, lots of 3rd-party nginx modules, as well as most of their external dependencies.

This customized OpenResty bundle is designed to serve as a full-featured CDN cache server while retaining OpenResty's capabilities as a high-performance dynamic web platform.

Based on the official OpenResty, this bundle includes LuaRocks, additional patches, 3rd-party nginx modules and lua libraries.

This bundle is maintained by Hanada (im@hanada.info).

The bundled software components are copyrighted by the respective copyright holders.

[Back to TOC](#table-of-contents)

# Building

From the repository root, build the image with Docker and check the nginx version:

```shell
docker build -t openresty:local .
docker run --rm openresty:local nginx -v
```

For builds targeting a different nginx version, see [OpenResty nginx patch ports](patches/openresty-nginx/README.md).

[Back to TOC](#table-of-contents)

# Testing

The patch regression suite requires a test image built with `--with-debug`.
It is not embedded in the runtime image and is not run by the Dockerfile.
To run the suite locally, use Docker, Git, and a POSIX-compatible shell:

```shell
docker build \
    --build-arg RESTY_DEBUG_OPTIONS=--with-debug \
    --tag openresty:test \
    .

bash util/ci/verify-image.sh debug openresty:test
bash util/ci/run-patch-tests.sh openresty:test
```

When testing an existing local installation instead, point the runner at the
patched nginx binary and the two test harness checkouts:

```shell
TEST_NGINX_BINARY=/path/to/nginx \
TEST_NGINX_ROOT=/path/to/test-nginx \
NGINX_TESTS_ROOT=/path/to/nginx-tests \
bash util/run-tests.sh
```

The `nginx-tests` suite includes cross-worker tests for [proxy_cache_lock_early_read](#proxy_cache_lock_early_read). HTTP/2 cancellation uses `IO::Socket::SSL` with ALPN; HTTP/3 cancellation uses `CryptX`.

[Back to TOC](#table-of-contents)

# Components

## Official OpenResty Bundle

For details on OpenResty's bundled components and features, refer to [openresty.org](https://openresty.org/).

[Back to TOC](#table-of-contents)

## Additional Nginx Modules

The following nginx module projects are added to the official OpenResty bundle, many of which are developed and maintained by Hanada. Modules prefixed with `ngx_http_` or `ngx_stream_` apply to HTTP or Stream respectively; unprefixed modules apply to both unless noted otherwise. Follow each project link for directives, variables, and examples.

| Project | Function |
| --- | --- |
| [ngx_backtrace_module](https://git.hanada.info/hanada/ngx_backtrace_module) | Records stack traces when nginx processes terminate abnormally. |
| [ngx_expr_module](https://git.hanada.info/hanada/ngx_expr_module) | Defines named expressions and `when` blocks for conditional configuration. |
| [ngx_geoip2_module](https://git.hanada.info/hanada/ngx_geoip2_module) | Looks up geographic and network information in MaxMind databases. |
| [ngx_http_access_control_module](https://git.hanada.info/hanada/ngx_http_access_control_module) | Applies variable-based access rules. |
| [ngx_http_auth_internal_module](https://git.hanada.info/hanada/ngx_http_auth_internal_module) | Validates internal authentication fingerprints received in request headers. |
| [ngx_http_cache_dechunk_filter_module](https://git.hanada.info/hanada/ngx_http_cache_dechunk_filter_module) | Enables byte-range responses from cached content originally received with chunked transfer encoding. |
| [ngx_http_cache_purge_module](https://git.hanada.info/hanada/ngx_http_cache_purge_module) | Builds cache keys and a persistent RocksDB index; deletes or invalidates entries by URL, prefix, host, or tag, with background processing and parent propagation. |
| [ngx_http_compression_module](https://git.hanada.info/hanada/ngx_http_compression_module) | Provides gzip, Brotli, Zstd, and deflate compression and decompression, precompressed files, Accept-Encoding normalization, and Vary handling. |
| [ngx_http_cors_module](https://git.hanada.info/hanada/ngx_http_cors_module) | Configures Cross-Origin Resource Sharing response headers and preflight handling. |
| [ngx_http_delay_module](https://git.hanada.info/hanada/ngx_http_delay_module) | Delays request processing. |
| [ngx_http_error_log_write_module](https://git.hanada.info/hanada/ngx_http_error_log_write_module) | Writes configured messages to the error log. |
| [ngx_http_extra_variables_module](https://git.hanada.info/hanada/ngx_http_extra_variables_module) | Exposes request, response, cache, and upstream information, including request measurements and upstream timing. |
| [ngx_http_grpc_filter_module](https://git.hanada.info/hanada/ngx_http_grpc_filter_module) | Provides equivalent hooks for gRPC upstream requests and responses. |
| [ngx_http_grpc_headers_control_module](https://git.hanada.info/hanada/ngx_http_grpc_headers_control_module) | Modifies gRPC upstream request and response headers. |
| [ngx_http_grpc_set_module](https://git.hanada.info/hanada/ngx_http_grpc_set_module) | Assigns variables while processing gRPC upstream response headers. |
| [ngx_http_headers_control_module](https://git.hanada.info/hanada/ngx_http_headers_control_module) | Sets, removes, appends, and rewrites client request and response headers. |
| [ngx_http_internal_redirect_module](https://git.hanada.info/hanada/ngx_http_internal_redirect_module) | Performs internal redirects in configurable request phases and supports HTTP redirects. |
| [ngx_http_label_module](https://git.hanada.info/hanada/ngx_http_label_module) | Defines configuration labels exposed as variables. |
| [ngx_http_limit_traffic_rate_filter_module](https://git.hanada.info/hanada/ngx_http_limit_traffic_rate_filter_module) | Shares a download bandwidth limit among concurrent responses with the same key, across workers. |
| [ngx_http_log_set_module](https://git.hanada.info/hanada/ngx_http_log_set_module) | Assigns variables before access logs are written. |
| [ngx_http_loop_detect_module](https://git.hanada.info/hanada/ngx_http_loop_detect_module) | Detects forwarding loops using the `CDN-Loop` request header. |
| [ngx_http_modsecurity_module](https://github.com/owasp-modsecurity/ModSecurity-nginx) | Integrates the ModSecurity v3 web application firewall. |
| [ngx_http_phase_control_module](https://git.hanada.info/hanada/ngx_http_phase_control_module) | Skips selected request processing phases before their handlers run. |
| [ngx_http_proxy_args_control_module](https://git.hanada.info/hanada/ngx_http_proxy_args_control_module) | Modifies query arguments sent to upstreams. |
| [ngx_http_proxy_auth_aws_module](https://git.hanada.info/hanada/ngx_http_proxy_auth_aws_module) | Generates AWS Signature Version 4 authentication for S3 upstream requests. |
| [ngx_http_proxy_auth_basic_module](https://git.hanada.info/hanada/ngx_http_proxy_auth_basic_module) | Generates HTTP Basic authentication for upstream requests. |
| [ngx_http_proxy_auth_internal_module](https://git.hanada.info/hanada/ngx_http_proxy_auth_internal_module) | Generates internal authentication fingerprints for upstream requests. |
| [ngx_http_proxy_auth_netstorage_module](https://git.hanada.info/hanada/ngx_http_proxy_auth_netstorage_module) | Generates authentication headers for Akamai NetStorage upstream requests. |
| [ngx_http_proxy_filter_module](https://git.hanada.info/hanada/ngx_http_proxy_filter_module) | Provides hooks for proxy access checks, request headers, response headers and bodies, and request finalization. |
| [ngx_http_proxy_headers_control_module](https://git.hanada.info/hanada/ngx_http_proxy_headers_control_module) | Modifies upstream request and response headers. |
| [ngx_http_proxy_redirect_follow_module](https://git.hanada.info/hanada/ngx_http_proxy_redirect_follow_module) | Follows upstream redirects without changing the client URI or cache key. |
| [ngx_http_proxy_request_cookies_control_module](https://git.hanada.info/hanada/ngx_http_proxy_request_cookies_control_module) | Modifies cookies sent to upstreams. |
| [ngx_http_proxy_set_module](https://git.hanada.info/hanada/ngx_http_proxy_set_module) | Assigns variables while processing upstream response headers. |
| [ngx_http_replace_filter_module](https://github.com/openresty/replace-filter-nginx-module) | Replaces matching response body content using regular expressions. |
| [ngx_http_rewrite_status_filter_module](https://git.hanada.info/hanada/ngx_http_rewrite_status_filter_module) | Rewrites response status codes. |
| [ngx_http_secure_link_hash_module](https://git.hanada.info/hanada/ngx_http_secure_link_hash_module) | Verifies hash-signed requests with optional time limits. |
| [ngx_http_secure_link_hmac_module](https://git.hanada.info/hanada/ngx_http_secure_link_hmac_module) | Verifies HMAC-signed requests with optional time limits. |
| [ngx_http_secure_link_sign_module](https://git.hanada.info/hanada/ngx_http_secure_link_sign_module) | Verifies RSA, RSA-PSS, ECDSA, and Ed25519 signatures with optional time limits. |
| [ngx_http_security_headers_filter_module](https://git.hanada.info/hanada/ngx_http_security_headers_filter_module) | Adds security response headers, including HSTS. |
| [ngx_http_server_redirect_module](https://git.hanada.info/hanada/ngx_http_server_redirect_module) | Redirects request processing to another virtual server. |
| [ngx_http_sorted_args_module](https://git.hanada.info/hanada/ngx_http_sorted_args_module) | Sorts and filters query arguments for normalized URLs and cache keys. |
| [ngx_http_ssl_strict_server_name_module](https://git.hanada.info/hanada/ngx_http_ssl_strict_server_name_module) | Controls the check between negotiated TLS SNI and the HTTP request host, with conditional configuration. |
| [ngx_http_sysguard_module](https://git.hanada.info/hanada/ngx_http_sysguard_module) | Limits request processing according to system load, memory, CPU usage, and response time. |
| [ngx_http_trim_filter_module](https://git.hanada.info/hanada/ngx_http_trim_filter_module) | Removes unnecessary HTML comments and whitespace, with optional inline JavaScript and CSS trimming. |
| [ngx_http_ua_parser_module](https://git.hanada.info/hanada/ngx_http_ua_parser_module) | Parses User-Agent values into browser, operating system, and device information. |
| [ngx_http_upstream_log_module](https://git.hanada.info/hanada/ngx_http_upstream_log_module) | Writes a separate log entry for each upstream attempt, with conditional logging and sampling. |
| [ngx_http_weserv_module](https://github.com/weserv/images) | Resizes, transforms, and converts images using libvips. |
| [ngx_lua_config_module](https://git.hanada.info/hanada/ngx_lua_config_module) | Declares typed directives and named upstream groups for Lua to read through `resty.config`. |
| [ngx_lua_events_module](https://github.com/Kong/lua-resty-events) | Supports publish/subscribe event delivery between nginx worker processes. |
| [ngx_lua_upstream_state_module](https://git.hanada.info/hanada/ngx_lua_upstream_state_module) | Lets Lua populate upstream state, timing, and peer information. |
| [ngx_lua_var_module](https://git.hanada.info/hanada/ngx_lua_var_module) | Registers writable variables and variable prefixes for Lua, and provides indexed access through `resty.var`. |
| [ngx_ssl_fingerprint_module](https://git.hanada.info/hanada/ngx_ssl_fingerprint_module) | Exposes JA3 and JA4 TLS client fingerprints, including HTTP/3. |
| [ngx_stat_module](https://git.hanada.info/hanada/ngx_stat_module) | Aggregates configurable metrics by group and time window. |
| [ngx_stream_access_control_module](https://git.hanada.info/hanada/ngx_stream_access_control_module) | Applies variable-based access rules. |
| [ngx_stream_error_log_write_module](https://git.hanada.info/hanada/ngx_stream_error_log_write_module) | Writes configured messages to the error log. |
| [ngx_stream_extra_variables_module](https://git.hanada.info/hanada/ngx_stream_extra_variables_module) | Exposes connection, session, and upstream information, including per-attempt timing and byte counts. |
| [ngx_stream_label_module](https://git.hanada.info/hanada/ngx_stream_label_module) | Defines configuration labels exposed as variables. |
| [ngx_stream_log_set_module](https://git.hanada.info/hanada/ngx_stream_log_set_module) | Assigns variables before access logs are written. |
| [ngx_stream_lua_upstream_module](https://git.hanada.info/hanada/ngx_stream_lua_upstream_module) | Exposes Lua APIs for inspecting and changing upstream peer state. |
| [ngx_tcp_fingerprint_module](https://git.hanada.info/hanada/ngx_tcp_fingerprint_module) | Exposes passive TCP client fingerprints (RTT collection is disabled in this bundle). |
| [ngx_var_module](https://git.hanada.info/hanada/ngx_var_module) | Defines variables using string, number, encoding, cryptographic, time, and IP functions. |

Build modules that require their own nginx core patches statically. For dynamic modules, use the same patched source and configuration headers as the server, including when using `--with-compat`.

[Back to TOC](#table-of-contents)

## Additional Lua Libraries

The following Lua libraries are additionally preinstalled in this bundle, either bundled from Git repositories or installed via LuaRocks.

| Project | Function |
| --- | --- |
| [api7-dkjson](https://luarocks.org/modules/membphis/api7-dkjson) | Encodes and decodes JSON in pure Lua (Apache APISIX fork of dkjson). |
| [api7-lua-resty-redis-connector](https://luarocks.org/modules/membphis/api7-lua-resty-redis-connector) | Provides connection and Sentinel failover utilities for `lua-resty-redis`. |
| [binaryheap](https://luarocks.org/modules/tieske/binaryheap) | Implements min/max binary heaps and priority queues in pure Lua. |
| [lpeg](https://luarocks.org/modules/gvvaughan/lpeg) | Provides Parsing Expression Grammar (PEG) pattern matching for Lua. |
| [lrandom](https://luarocks.org/modules/edubart/lrandom) | Generates pseudorandom numbers in Lua using the Mersenne Twister algorithm. |
| [lua-ffi-zlib](https://luarocks.org/modules/hamish/lua-ffi-zlib) | Provides LuaJIT FFI bindings to zlib for streaming compression and decompression. |
| [lua-lolhtml](https://luarocks.org/modules/hanada/lua-lolhtml) | Parses and rewrites streaming HTML with a CSS selector API powered by `lol-html`. |
| [lua-resty-balancer](https://github.com/openresty/lua-resty-balancer) | Implements round-robin and consistent-hash (chash) load balancers for OpenResty. |
| [lua-resty-captcha](https://luarocks.org/modules/hanada/lua-resty-captcha) | Generates CAPTCHA challenge images for OpenResty. |
| [lua-resty-cookie](https://git.hanada.info/hanada/lua-resty-cookie) | Parses and formats HTTP cookies for OpenResty. |
| [lua-resty-ctx](https://luarocks.org/modules/hanada/lua-resty-ctx) | Shares `ngx.ctx` across internal redirects and subrequests in OpenResty. |
| [lua-resty-expr](https://luarocks.org/modules/membphis/lua-resty-expr) | Evaluates structured rule expressions in Lua for OpenResty. |
| [lua-resty-gd](https://luarocks.org/modules/hanada/lua-resty-gd) | Provides LuaJIT FFI bindings to `libgd` for image creation and manipulation. |
| [lua-resty-healthcheck](https://luarocks.org/modules/kong/lua-resty-healthcheck) | Performs active and passive health checks for upstream servers in OpenResty. |
| [lua-resty-hmac-ffi](https://luarocks.org/modules/jkeys089/lua-resty-hmac-ffi) | Computes HMAC message authentication codes via LuaJIT FFI. |
| [lua-resty-http](https://luarocks.org/modules/pintsized/lua-resty-http) | Provides a nonblocking cosocket HTTP/HTTPS client for OpenResty. |
| [lua-resty-ipmatcher](https://luarocks.org/modules/membphis/lua-resty-ipmatcher) | Performs high-performance IPv4/IPv6 address and CIDR prefix matching. |
| [lua-resty-jit-uuid](https://luarocks.org/modules/thibaultcha/lua-resty-jit-uuid) | Generates and validates UUIDs without external dependencies in LuaJIT and OpenResty. |
| [lua-resty-jwt](https://luarocks.org/modules/cdbattags/lua-resty-jwt) | Signs, verifies, and decodes JSON Web Tokens (JWT) in OpenResty. |
| [lua-resty-kafka](https://luarocks.org/modules/doujiang24/lua-resty-kafka) | Provides a nonblocking cosocket Apache Kafka client driver for OpenResty. |
| [lua-resty-ldap](https://luarocks.org/modules/membphis/lua-resty-ldap) | Provides a nonblocking cosocket LDAP client library for OpenResty. |
| [lua-resty-ljsonschema](https://luarocks.org/modules/tieske/lua-resty-ljsonschema) | Validates Lua tables against JSON Schema definitions. |
| [lua-resty-m3u8](https://luarocks.org/modules/hanada/lua-resty-m3u8) | Parses and serializes HLS M3U8 playlists for OpenResty. |
| [lua-resty-maxminddb](https://github.com/anjia0532/lua-resty-maxminddb) | Queries MaxMind GeoIP2/GeoLite2 MMDB databases via LuaJIT FFI. |
| [lua-resty-mlcache](https://git.hanada.info/hanada/lua-resty-mlcache) | Provides multi-level caching across worker LRU (L1), shared memory (L2), and L3 callbacks. |
| [lua-resty-multipart-parser](https://luarocks.org/modules/hanada/lua-resty-multipart-parser) | Parses `multipart/form-data` HTTP request payloads in OpenResty. |
| [lua-resty-openidc](https://luarocks.org/modules/hanszandbelt/lua-resty-openidc) | Implements OpenID Connect Relying Party (RP) and OAuth 2.0 Resource Server (RS) flows. |
| [lua-resty-openssl](https://luarocks.org/modules/fffonion/lua-resty-openssl) | Provides LuaJIT FFI bindings to OpenSSL for TLS, X.509, and cryptographic operations. |
| [lua-resty-redis-cluster](https://luarocks.org/modules/membphis/lua-resty-redis-cluster) | Provides a nonblocking Redis Cluster client for OpenResty. |
| [lua-resty-saml](https://github.com/api7/lua-resty-saml) | Implements SAML 2.0 Service Provider (SP) authentication for OpenResty. |
| [lua-resty-session](https://luarocks.org/modules/bungle/lua-resty-session) | Manages encrypted, signed client sessions with pluggable storage backends for OpenResty. |
| [lua-resty-template](https://luarocks.org/modules/bungle/lua-resty-template) | Renders HTML and text templates in Lua and OpenResty. |
| [lua-resty-timer](https://luarocks.org/modules/kong/lua-resty-timer) | Extends OpenResty timers with cancellation, recurring execution, and GC safety. |
| [lua-resty-timer-ng](https://luarocks.org/modules/kong/lua-resty-timer-ng) | Provides a scalable timer manager that multiplexes tasks over shared OpenResty timers. |
| [lua-resty-worker-events](https://luarocks.org/modules/kong/lua-resty-worker-events) | Broadcasts inter-worker events across nginx workers using shared memory. |
| [lua_pack](https://luarocks.org/modules/kong/lua_pack) | Packs and unpacks binary data structures in Lua. |
| [luafilesystem](https://luarocks.org/modules/hisham/luafilesystem) | Exposes portable filesystem inspection and directory operations for Lua. |
| [luaxxhash](https://luarocks.org/modules/szensk/luaxxhash) | Computes fast non-cryptographic xxHash digests via LuaJIT FFI. |
| [lyaml](https://luarocks.org/modules/gvvaughan/lyaml) | Provides `libYAML` bindings for parsing and emitting YAML in Lua. |
| [net-url](https://luarocks.org/modules/golgote/net-url) | Parses, builds, and normalizes URLs and query strings in Lua. |
| [penlight](https://luarocks.org/modules/tieske/penlight) | Supplies general-purpose Lua utility libraries for strings, tables, paths, and functional helpers. |
| [xml2lua](https://luarocks.org/modules/manoelcampos/xml2lua) | Parses and serializes XML documents in pure Lua. |

[Back to TOC](#table-of-contents)

## Other Libraries and Components

The following native libraries, tools, and rule/data sets are additionally built or bundled into this image.

| Project | Function |
| --- | --- |
| [Brotli](https://github.com/google/brotli) | Provides Brotli compression and decompression for HTTP responses and TLS certificate compression. |
| [coreruleset](https://github.com/coreruleset/coreruleset) | Supplies the OWASP ModSecurity Core Rule Set (CRS) for web application firewall protection. |
| [libmaxminddb](https://github.com/maxmind/libmaxminddb) | Reads MaxMind MMDB geolocation databases for `ngx_geoip2_module` and `lua-resty-maxminddb`. |
| [libvips](https://github.com/libvips/libvips) | Provides fast, low-memory image processing for `ngx_http_weserv_module`. |
| [LuaRocks](https://luarocks.org/) | Installs and manages Lua modules (rocks) bundled in or added to the image. |
| [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) | Provides the ModSecurity v3 WAF engine used by `ngx_http_modsecurity_module`. |
| [OpenSSL](https://github.com/openssl/openssl) | Provides TLS/SSL, QUIC, and cryptographic primitives with OpenResty patches and Brotli/Zstd support. |
| [PCRE2](https://github.com/PCRE2Project/pcre2) | Provides Perl-compatible regular expression matching for nginx and OpenResty modules. |
| [sregex](https://github.com/openresty/sregex) | Provides streaming non-backtracking regular expression matching for `ngx_http_replace_filter_module`. |
| [uap-core](https://github.com/ua-parser/uap-core) | Supplies the shared User-Agent regular expression database (`regexes.yaml`) for `uap-cpp`. |
| [uap-cpp](https://github.com/ua-parser/uap-cpp) | Parses User-Agent strings in C++ for `ngx_http_ua_parser_module`. |
| [zlib](https://github.com/madler/zlib) | Provides gzip and deflate compression for nginx, OpenSSL, and Lua libraries. |
| [Zstd](https://github.com/facebook/zstd) | Provides Zstandard compression and decompression for HTTP responses and TLS certificate compression. |

[Back to TOC](#table-of-contents)

# Additional Features

The following sections describe extensions maintained in this bundle's patches. The nginx configure options `--without-client` and `--without-ext` disable the internal HTTP client and all nginx-ext features, respectively. Add-on modules can check `NGX_CLIENT` and `NGX_EXT` at compile time.

[Back to TOC](#table-of-contents)

## Resolver

Resolver extensions apply to HTTP, Stream and Mail.

```nginx
http {
    nameserver dns {
        server 192.0.2.53 weight=2;
        server 192.0.2.54;
        local /etc/resolv.conf level=2;
        server 203.0.113.53 level=3;
    }

    resolver dns ipv6=off max_ttl=5m
                 negative_valid=10s error_valid=1s stale_valid=5m;
    resolver_timeout 5s;
    resolver_next_nameserver error timeout rcode_servfail;
}
```

### Named DNS server groups

#### nameserver

* **Syntax:** `nameserver name { ... }`

* **Default:** —

* **Context:** *http, stream, mail*

Defines a group of DNS servers. Group names are local to their HTTP, Stream or Mail block. A `resolver` directive may reference a group before its definition.

The block accepts `server` and `local`:

```nginx
server address [level=number] [weight=number]
               [max_fails=number] [fail_timeout=time];
local file [level=number] [weight=number]
           [max_fails=number] [fail_timeout=time];
```

`local` reads nameserver addresses from a resolv.conf file when the configuration is loaded.

| Parameter | Default | Description |
| --- | --- | --- |
| `level` | `1` | Smaller levels are tried first on a cache miss. |
| `weight` | `1` | Weight for round-robin selection within a level. |
| `max_fails` | `0` | Transport failures before temporary exclusion; `0` disables exclusion. |
| `fail_timeout` | `10s` | Failure counting window and exclusion time. |

The default port is 53. Server hostnames are resolved when the configuration is loaded. If every server in the group is excluded, selection temporarily considers all servers available.

### Extended TTL and stale caching

#### resolver

Extends the [HTTP resolver](https://nginx.org/en/docs/http/ngx_http_core_module.html#resolver), [Stream resolver](https://nginx.org/en/docs/stream/ngx_stream_core_module.html#resolver) and [Mail resolver](https://nginx.org/en/docs/mail/ngx_mail_core_module.html#resolver) directives.

A single server argument selects a nameserver group in the current HTTP, Stream or Mail block. If no group matches, nginx parses the argument as an address or hostname. Multiple server arguments and `local=on` retain address-list processing. Mail retains `resolver off`.

The following optional parameters are added:

| Parameter | Default | Description |
| --- | --- | --- |
| `min_ttl=time` | `0` | Minimum positive-answer TTL. |
| `max_ttl=time` | `0` | Maximum positive-answer TTL; `0` adds no limit. |
| `negative_valid=time` | `0` | Maximum cache lifetime for NXDOMAIN and NODATA. |
| `error_valid=time` | `0` | Maximum cache lifetime for final lookup failures. |
| `stale_valid=time` | `0` | Additional time during which expired positive answers may be returned while refreshing in the background. |

`valid` cannot be used with `min_ttl` or `max_ttl`, including `valid=0`. Negative and failure lifetimes use the smallest applicable TTL, their configured limit and a nonzero `valid`. Negative TTLs use the smaller SOA TTL and MINIMUM value. A zero negative TTL is not cached.

Stale answers remain available until their original validity plus `stale_valid`. Any refresh that yields no usable answer, including NXDOMAIN or NODATA, keeps the previous positive answer until that deadline. Neither access nor failed refreshes extend the deadline. A CNAME refresh replaces the cached answer only after its target resolves. When A and AAAA replies disagree, usable addresses from either family take precedence over a DNS error from the other. All levels of a resolver share the same cache.

### Failover and retry controls

#### resolver_next_nameserver

* **Syntax:** `resolver_next_nameserver condition ...;`

* **Syntax:** `resolver_next_nameserver off;`

* **Default:** `resolver_next_nameserver error timeout;`

* **Context:** *http, stream, mail, server, location, upstream*

Specifies when another DNS server may be tried. Conditions are `error`, `timeout`, `invalid_response`, `nodata`, `rcode_formerr`, `rcode_servfail`, `rcode_nxdomain`, `rcode_notimp` and `rcode_refused`. RCODEs greater than 5 use `invalid_response`.

`off` disables retries while allowing the current attempt to complete. It takes precedence over any other conditions set at the same configuration level. Truncation fallback to TCP uses the same attempt. Exhausting a round does not start another round until the resend timer expires.

#### resolver_next_nameserver_timeout

* **Syntax:** `resolver_next_nameserver_timeout time;`

* **Default:** `resolver_next_nameserver_timeout 0;`

* **Context:** *http, stream, mail, server, location, upstream*

Limits the time during which another nameserver may be tried. `0` disables the limit. The window starts with the first attempt and is not restarted for another level, CNAME or SRV target. `resolver_timeout` retains its existing query timeout semantics.

#### resolver_next_nameserver_tries

* **Syntax:** `resolver_next_nameserver_tries number;`

* **Default:** `resolver_next_nameserver_tries 0;`

* **Context:** *http, stream, mail, server, location, upstream*

Limits attempts, including the first attempt, retransmissions and CNAME/SRV follow-up queries. `0` disables the limit. Waiters sharing a query retain independent limits.

[Back to TOC](#table-of-contents)

## Lua

Adds Lua APIs and configuration directives across `lua-resty-core` and the Lua nginx modules.

### Extended Lua APIs

#### ngx.resolver

```lua
local resolver = require "ngx.resolver"

local address, err = resolver.resolve("backend.example")
local addrs, err = resolver.resolve_all("backend.example", true, false)
local name, err = resolver.reverse("192.0.2.1")
```

| Call | Result |
| --- | --- |
| `resolve(hostname[, ipv4[, ipv6]])` | The first matching IP as a string. Defaults to IPv4 only. An IP literal is returned directly. |
| `resolve_all(hostname[, ipv4[, ipv6]])` | All matching addresses as an array of `{ addr = "...", type = 4 }` or `{ addr = "...", type = 6 }`. Both families are enabled by default. |
| `reverse(ip)` | The PTR hostname of an IPv4 or IPv6 address. |

Lookups return `nil, err` on DNS failure. The boolean family flags filter the result. The nginx `resolver` directive selects which queries to send. All three methods share the resolver, timeout and cache of the current HTTP location or Stream server.

Use these methods in HTTP server rewrite, rewrite, preaccess, access, precontent and content, in Stream access, preread and content, or in timers in either subsystem. Resolve upstream names before entering the balancer phase.

#### ngx.http

Sends an HTTP or HTTPS request through a named [client server](#client). Available in HTTP server rewrite, rewrite, preaccess, access, precontent and content, in Stream access, preread and content, and in timers in both subsystems.

| Call | Result |
| --- | --- |
| `ngx.http.request_uri(url[, options])` | Waits for the complete response and returns `status`, `headers` and `body` in a table. The default body limit is 16 MiB. |
| `ngx.http.request(url[, options])` | Returns `status`, `headers` and `body_reader` when the response headers arrive. There is no default total body limit. |

```lua
local res, err = ngx.http.request_uri("https://example.org/status", {
    headers = { Host = "example.org" },
})
if not res then
    return nil, err
end
return res.status, res.body
```

The URL must be absolute. Options include `server` (default `@client`), `method` (default `GET`), `headers`, `query`, `body` and `max_response_bytes`. A query string or argument table replaces the URL query. Response header names are case-insensitive. Repeated fields are returned as an array.

Both calls accept a request body string or a function that receives a suggested chunk size and returns a nonempty string, `nil` at EOF, or `nil, err`. For streaming responses, `res.body_reader([size])` reads up to the requested number of bytes (default 16 KiB) and uses the same EOF and error conventions. Call `res:close()` when stopping early. Transport errors return `nil, err`. HTTP error responses retain their status and body.

#### ngx.fs

Available in HTTP and Stream Lua contexts that can yield, including timers. The optional pool name defaults to `default_lua_io`. Define it with [thread_pool](https://nginx.org/en/docs/ngx_core_module.html#thread_pool).

The API is adapted from the [lua-nginx-module asynchronous file I/O proposal](https://github.com/openresty/lua-nginx-module/pull/2489).

| Operation | Description |
| --- | --- |
| `ngx.fs.read_file(path, max_bytes[, pool])` | Reads a regular file in one thread-pool task. A `nil` limit uses the file size at open time. |
| `ngx.fs.append_file(path, data[, pool])` | Opens, appends, and closes in one thread-pool task. Returns the number of bytes written. |
| `ngx.fs.open(path[, mode[, pool]])` | Opens a file in mode `r`, `w`, `a`, `r+`, or `w+`. |
| `file:read(size[, offset])` | Reads up to `size` bytes from the given offset. Returns an empty string at EOF. |
| `file:write(data[, offset])` | Writes from the given offset and returns the number of bytes written. Append mode writes at the end. |
| `file:close()` | Closes the handle. |
| `ngx.fs.stat(path[, pool])` | Returns file metadata. For symbolic links, returns the link's metadata. |

Offsets default to zero. Read sizes and offsets must be integers. Reads return Lua strings up to the LuaJIT string-size limit. I/O failures return `nil, err`. Append and write return the byte count from a single write without fsync. `file:close()` runs synchronously and invalidates the handle even if the close reports an error.

#### tcpsock:getbytes

`local sent, received = sock:getbytes()` returns the bytes written to and read from an upstream TCP cosocket in HTTP or Stream. Counts start at zero on each `connect()`, including reuse from the keepalive pool. They include partial transfers and buffered reads, and remain available after `close()` or `setkeepalive()` until the same socket object reconnects. For TLS connections the counts are plaintext protocol bytes. Counts above `2^53` are returned as LuaJIT `int64_t` values to preserve precision.

### Balancer upstream TLS session cache

#### balancer_ssl_session_cache

* **Syntax:** `balancer_ssl_session_cache number;`

* **Default:** `balancer_ssl_session_cache 256;`

* **Context:** *upstream*

Sets the maximum number of upstream TLS sessions each worker caches for peers selected by `ngx.balancer.set_current_peer()`. Entries are allocated on demand and the least recently used entry is evicted when the cache is full. A value of zero disables the cache. Upstream TLS session reuse must be enabled. Sessions can be reused across locations or Stream servers in the same upstream group when the TLS context, peer and local addresses, SNI, upstream TLS name and offered ALPN match. Connections using client certificates or Lua upstream certificate or verification callbacks perform a full handshake.

### Preaccess phase Lua handlers

#### preaccess_by_lua_block

* **Syntax:** `preaccess_by_lua_block { lua-script }`

* **Default:** —

* **Context:** *http, server, location, location if*

* **Phase:** *preaccess*

Runs the inline Lua code for each request during nginx's preaccess phase, after
rewrite processing and before the access phase. This is useful for early
request filtering, authentication, request-body inspection, internal redirects,
and work that must happen before access handlers.

The preaccess Lua context is yieldable. APIs such as `ngx.sleep`, cosockets,
subrequests, and request-body APIs can therefore be used subject to their normal
OpenResty restrictions. `ngx.exit` and `ngx.exec` can terminate or redirect the
request before later phases run.

By default, the handler is postponed to the end of the preaccess phase. Use
`preaccess_by_lua_no_postpone` when it must run at its natural position among
other preaccess handlers.

```nginx
location /protected {
    preaccess_by_lua_block {
        if not ngx.req.get_headers()["authorization"] then
            return ngx.exit(ngx.HTTP_UNAUTHORIZED)
        end
    }

    proxy_pass http://backend;
}
```

#### preaccess_by_lua_file

* **Syntax:** `preaccess_by_lua_file path;`

* **Default:** —

* **Context:** *http, server, location, location if*

* **Phase:** *preaccess*

Equivalent to `preaccess_by_lua_block`, except that the Lua source or LuaJIT
bytecode is loaded from `path`. Nginx variables may be used in the path. A
relative path is resolved against nginx's server prefix.

With `lua_code_cache on`, the file is loaded on the first request and cached;
reload nginx after changing it. `lua_code_cache off` can be used temporarily
during development.

```nginx
location /protected {
    preaccess_by_lua_file conf/lua/preaccess.lua;
    proxy_pass http://backend;
}
```

#### preaccess_by_lua_no_postpone

* **Syntax:** `preaccess_by_lua_no_postpone on | off;`

* **Default:** `preaccess_by_lua_no_postpone off;`

* **Context:** *http*

Controls whether `preaccess_by_lua_block` and `preaccess_by_lua_file` are
postponed to the end of the preaccess phase. The default `off` runs Lua after
the other preaccess handlers. When set to `on`, the Lua handler runs at its
natural registered position among handlers such as `limit_req` and
`limit_conn`; normal completion continues through the remaining handlers.

### Stream access phase Lua handlers

#### access_by_lua_block

* **Syntax:** `access_by_lua_block { lua-script }`

* **Default:** —

* **Context:** *stream, server*

* **Phase:** *access*

Runs Lua during the access phase of a TCP or UDP session, after `allow` and `deny` by default. The handler can yield, send data with `ngx.print` or `ngx.say`, or end the session with `ngx.exit`. See the [HTTP directive](https://github.com/openresty/lua-nginx-module#access_by_lua_block).

#### access_by_lua_file

* **Syntax:** `access_by_lua_file path;`

* **Default:** —

* **Context:** *stream, server*

* **Phase:** *access*

Loads the Stream access handler from a file. Paths, variables and code caching follow the [HTTP directive](https://github.com/openresty/lua-nginx-module#access_by_lua_file).

#### access_by_lua_no_postpone

* **Syntax:** `access_by_lua_no_postpone on | off;`

* **Default:** `access_by_lua_no_postpone off;`

* **Context:** *stream*

Controls whether the Lua handler runs at the end of the Stream access phase. See the [HTTP directive](https://github.com/openresty/lua-nginx-module#access_by_lua_no_postpone).

[Back to TOC](#table-of-contents)

## Core

### Trailing-slash location redirects

#### auto_redirect

* **Syntax:** `auto_redirect on | off | default;`

* **Default:** `auto_redirect default;`

* **Context:** *http, server, location*

Controls the automatic permanent redirect for a prefix location whose name ends with `/` when the request URI matches the location name without the trailing slash. `on` enables the redirect, `off` disables it, and `default` preserves the behavior selected by directives such as `proxy_pass`.
This directive is ported from [Angie](https://github.com/webserver-llc/angie/commit/bdaded513096c1df359f8ab540f57139a858cdbe).

### Accepting HTTP and HTTPS on the same port

#### listen

* **Syntax:** `listen address[:port] [ssl] [https_allow_http] ...;`

* **Default:** `listen *:80 | *:8000;`

* **Context:** *server*

Refer to [listen](https://nginx.org/en/docs/http/ngx_http_core_module.html#listen) for the original directive behavior. Adds the `https_allow_http` parameter, which allows a listener configured with `ssl` to accept both HTTP and HTTPS. The extension is from [Tengine](https://github.com/alibaba/tengine).

### Request ID generation and inheritance

Based on the original nginx built-in variable $request_id, it supports inheriting unique IDs from request headers or any variables. In addition to random hex id, unique ID generation also supports trace id based on request characteristics.

#### request_id_algorithm

* **Syntax:** `request_id_algorithm hexid | traceid;`

* **Default:** `request_id_algorithm hexid;`

* **Context:** *http, server, location*

Specify the format of the request ID.

#### request_id_header

* **Syntax:** `request_id_header header_name;`

* **Default:** —

* **Context:** *http, server, location*

Specifies the request header from which to inherit the request ID. The first matching header is used. Its value must contain 1 to 1024 bytes, using only ASCII letters, digits, periods (`.`), hyphens (`-`), and underscores (`_`). If the header is not configured, is missing, or has an invalid value, a new ID is generated using `request_id_algorithm`.

### Configurable default error pages

Configure the representation and diagnostic fields of nginx's built-in error responses.

#### error_page_format

* **Syntax:** `error_page_format default | json | xml;`

* **Default:** `error_page_format default;`

* **Context:** *http, server, location*

Select the output format for built-in error pages. `default` uses the HTML response, while `json` and `xml` use structured responses with the `application/json` and `application/xml` content types. Structured responses always contain the status code, error reason, and error message.

#### error_page_field

* **Syntax:** `error_page_field name $variable;`

* **Default:** —

* **Context:** *http, server, location*

Add a field backed by an nginx variable to built-in 4xx/5xx error responses. HTML responses display configured fields in a table; JSON and XML responses add them to the structured body. Field values are resolved once per response and escaped for the selected format. A missing or empty variable is rendered as `-`.

Multiple `error_page_field` directives preserve declaration order. The complete field list is inherited from the previous configuration level only when the current level defines no fields. Field names must start with a letter or underscore; subsequent characters may also contain digits, hyphens, and periods.

`status`, `reason` and `message` are always included and cannot be overridden by `error_page_field`.

Configure the required diagnostic fields explicitly:

```nginx
error_page_format json;
error_page_field date $time_iso8601;
error_page_field ip $remote_addr;
error_page_field server $hostname;
error_page_field id $request_id;
```

### Ignoring invalid Range headers

#### ignore_invalid_range

* **Syntax:** `ignore_invalid_range on | off;`

* **Default:** `ignore_invalid_range off;`

* **Context:** *http, server, location*

Specify whether to ignore an invalid range header. If enabled, invalid range headers are ignored, and the full content will be responded to the client. Otherwise, the client will receive a 416 status. The invalid range headers are not cleared, just ignored.

### Conditional error pages

#### error_page

* **Syntax:** `error_page code ... [=[response]] uri;`

* **Default:** —

* **Context:** *http, server, location, when*

Refer to [error_page](https://nginx.org/en/docs/http/ngx_http_core_module.html#error_page) for the original directive behavior.

Define conditions with `ngx_expr_module` and place each conditional error page in a `when` block. Multiple condition references in one `when` are ANDed; prefix a reference with `!` to negate it. Entries retain configuration order, so an earlier unconditional error page for the same status takes precedence over a later conditional entry.

```nginx
expr use_json_error str_eq $http_accept application/json;

when use_json_error {
    error_page 404 /404.json;
}
```

The previous configuration level is used when the current level has no entries or all of its `when` conditions are false. Any unconditional entry or matching condition selects the current level as a whole. If that level has no active mapping for the response status, no parent mapping is used. `no_error_pages` stops inheritance.

### Conditional request and not-modified checking

#### ignore_if_unmodified_since

* **Syntax:** `ignore_if_unmodified_since on | off;`

* **Default:** `ignore_if_unmodified_since off;`

* **Context:** *http, server, location*

Specify whether to ignore the `If-Unmodified-Since` request header. If enabled, the `If-Unmodified-Since` request header will be ignored. Otherwise, the `If-Unmodified-Since` request header will be checked.

#### ignore_if_match

* **Syntax:** `ignore_if_match on | off;`

* **Default:** `ignore_if_match off;`

* **Context:** *http, server, location*

Specify whether to ignore the `If-Match` request header. If enabled, the `If-Match` request header will be ignored. Otherwise, the `If-Match` request header will be checked.

#### not_modified_check

* **Syntax:** `not_modified_check off | any | strict | prefer_if_none_match;`

* **Default:** `not_modified_check strict;`

* **Context:** *http, server, location*

Specifies how to check if the response is unmodified (304 Not Modified):

* `off`: Do not check if the response is unmodified. The response is always considered modified.
* `any`: Check if the response is unmodified **if either** `If-Modified-Since` **or** `If-None-Match` request headers are present. If **any of the headers' checks pass**, a 304 response is returned.
* `strict`:
  - If **only one header** (`If-Modified-Since` **or** `If-None-Match`) is present, check that header. If its condition is met, return 304 (Not Modified).
  - If **both headers** are present, **both must pass their checks** to return 304 (Not Modified).
  - If neither header is present, the response is considered modified.
* `prefer_if_none_match`:
  - If **only one header** (`If-Modified-Since` **or** `If-None-Match`) is present, check that header. If its condition is met, return 304 (Not Modified).
  - If **both headers** are present, **only the `If-None-Match` header's condition must be satisfied** to return 304 (Not Modified).
  - If neither header is present, the response is considered modified.

[Back to TOC](#table-of-contents)

## Internal HTTP Client

### Internal client servers

#### client

* **Syntax:** `client;`

* **Default:** —

* **Context:** *server*

Declares an HTTP server for internally generated requests. It takes one literal `server_name` beginning with `@` and does not accept a `listen` directive. If `@client` is not configured, nginx creates the following default server in the HTTP configuration.

```nginx
server {
    client;
    server_name @client;
    access_log off;

    location / {
        proxy_pass $scheme://$host$is_request_port$request_port;
        proxy_set_header Host $http_host;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_ssl_server_name on;
        proxy_ssl_name $http_host;
    }
}
```

The internal request implementation is adapted from [Angie’s HTTP client module](https://github.com/webserver-llc/angie/commit/d17c5df825f2afdd7f5134b668d35a0b0d546544).

The proxy destination uses the URL scheme and host. `$is_request_port$request_port` includes the colon and port only when the URL specifies a port. The caller supplies the HTTP `Host` header. Configure a `resolver` for destinations that require DNS.

[Back to TOC](#table-of-contents)

## SSL

### On-demand certificate loading

#### ssl_certificate_load

* **Syntax:** `ssl_certificate_load default | runtime;`

* **Default:** `ssl_certificate_load default;`

* **Context:** *http, server*

Specifies when certificates and private keys configured by `ssl_certificate`
and `ssl_certificate_key` are loaded. In `default` mode, files specified by
constant paths are loaded during startup or reload. In `runtime` mode, these
files are loaded on demand during TLS handshakes, in the same way as files
specified by paths containing variables.

If either path contains variables, certificates and private keys are always
loaded on demand at runtime, regardless of the selected mode.
`ssl_certificate_cache` also applies to files loaded in `runtime` mode.
The setting is inherited unless overridden. Also available in Stream (`stream`, `server`).

### TLS certificate compression

#### ssl_certificate_compression

Extends the nginx [ssl_certificate_compression](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_certificate_compression) directive to support runtime certificates and OCSP stapling with OpenSSL 3.2 or later.

When a compressed version of the current certificate chain and staple is unavailable, the server sends the ordinary TLS 1.3 Certificate message. Worker processes use the `default` thread pool to compress new entries in builds with thread support. Also available in Stream.

### OCSP verification and stapling HTTP clients

#### ssl_ocsp_http_client

* **Syntax:** `ssl_ocsp_http_client @name;`

* **Default:** `ssl_ocsp_http_client @client;`

* **Context:** *http, server*

Selects the HTTP client server used to check the OCSP status of client certificates. The named server must declare [client](#client). Also available in Stream (`stream`, `server`).

#### ssl_stapling_http_client

* **Syntax:** `ssl_stapling_http_client @name;`

* **Default:** `ssl_stapling_http_client @client;`

* **Context:** *http, server*

Selects the HTTP client server used to fetch OCSP responses for stapling. Both directives accept the same named server. The OCSP client sends an HTTP GET to the responder. Also available in Stream (`stream`, `server`).

```nginx
http {
    ssl_ocsp_http_client @ocsp;
    ssl_stapling_http_client @ocsp;

    server {
        client;
        server_name @ocsp;
        access_log off;

        location / {
            proxy_pass http://$host$is_request_port$request_port;
            proxy_set_header Host $http_host;
        }
    }
}
```

### Handshake delay and conditional rejection

#### ssl_reject_handshake

* **Syntax:** `ssl_reject_handshake on | off;`

* **Default:** `ssl_reject_handshake off;`

* **Context:** *http, server, when*

Refer to [ssl_reject_handshake](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_reject_handshake) for the original directive behavior.

Define conditions with `ngx_expr_module` and place conditional settings in `when` blocks. Also available in Stream (`stream`, `server`, `when`).

#### ssl_delay_handshake

* **Syntax:** `ssl_delay_handshake time;`

* **Default:** `ssl_delay_handshake 0;`

* **Context:** *http, server, when*

Delays the TLS handshake by the specified time. The value can contain variables. The zero value disables the delay.

The delay is applied before handshake rejection and counts toward the handshake timeout. Also available in Stream (`stream`, `server`, `when`).

> The directive is supported when using OpenSSL 1.1.1 or later, BoringSSL, and AWS-LC.

```nginx
http {
    expr restricted str_eq $ssl_server_name restricted.example.com;
    var $handshake_delay set 250ms;

    when restricted {
        ssl_delay_handshake $handshake_delay;
        ssl_reject_handshake on;
    }
}
```

### Dynamic TLS record sizing

By initially sending small (1 TCP segment) sized records, we are able to avoid HoL blocking of the first byte. This means TTFB is sometime lower by a whole RTT.

By sending increasingly larger records later in the connection, when HoL is not a problem, we reduce the overhead of TLS record (29 bytes per record with GCM/CHACHA-POLY).

Start each connection with small records (1369 bytes by default, configurable with `ssl_dynamic_record_low_size`).

After a given number of records (40, configurable with `ssl_dynamic_record_threshold`), start sending larger records (4229 bytes, `ssl_dynamic_record_high_size`).

Eventually after the same number of records, start sending the largest records (ssl_buffer_size).

In case the connection idles for a given amount of time (1s, `ssl_dynamic_record_timeout`), the process repeats itself (i.e. begin sending small records again).

#### ssl_dynamic_record

* **Syntax:** `ssl_dynamic_record on | off;`

* **Default:** `ssl_dynamic_record off;`

* **Context:** *http, server*

Enables dynamic TLS record sizing.

#### ssl_dynamic_record_timeout

* **Syntax:** `ssl_dynamic_record_timeout time;`

* **Default:** `ssl_dynamic_record_timeout 1s;`

* **Context:** *http, server*

We want the initial records to fit into one TCP segment so we don't get TCP HoL blocking due to TCP Slow Start.

A connection always starts with small records, but after a certain number of records have been sent, we increase the record size to reduce header overhead.

After a connection has idled for the specified timeout, the process starts again with small records. A value of `0` disables dynamic TLS record sizing.

#### ssl_dynamic_record_low_size

* **Syntax:** `ssl_dynamic_record_low_size size;`

* **Default:** `ssl_dynamic_record_low_size 1369;`

* **Context:** *http, server*

Sets the initial record size, also used after an idle timeout. The default accounts for the maximum TLS and IPv6 overhead in one TCP segment: 1369 = 1500 - 40 (IP) - 20 (TCP) - 10 (Time) - 61 (TLS overhead). The size is limited to `ssl_buffer_size`.

#### ssl_dynamic_record_high_size

* **Syntax:** `ssl_dynamic_record_high_size size;`

* **Default:** `ssl_dynamic_record_high_size 4229;`

* **Context:** *http, server*

Sets the intermediate record size. The default accounts for three TCP segments: 4229 = (1500 - 40 - 20 - 10) * 3 - 61. The size is limited to `ssl_buffer_size`.

#### ssl_dynamic_record_threshold

* **Syntax:** `ssl_dynamic_record_threshold number;`

* **Default:** `ssl_dynamic_record_threshold 40;`

* **Context:** *http, server*

Dynamic record sizing is based on [Vlad Krasnov’s patch for Cloudflare](https://github.com/cloudflare/sslconfig/tree/3e45b99/patches).

### SSL handshake timing variables

New variables are introduced to get the start timestamp, end timestamp, and time taken for the SSL handshake.

| Variable                          | Description |
| ---                               | ---         |
| **$ssl_handshake_start_msec**     | SSL handshake start timestamp in seconds with the milliseconds resolution.|
| **$ssl_handshake_end_msec**       | SSL handshake finish timestamp in seconds with the milliseconds resolution.|
| **$ssl_handshake_time**           | Keeps time spent on ssl handshaking in seconds with the milliseconds resolution. |

Also available in Stream.

[Back to TOC](#table-of-contents)

## Proxy and its friends

### Keepalive for dynamic upstreams

Each worker can reuse idle HTTP/1.1 connections for dynamically resolved `proxy_pass` targets. Targets that match a configured `upstream` group use that group's own connection settings.

#### proxy_dynamic_keepalive

* **Syntax:** `proxy_dynamic_keepalive number;`

* **Default:** `proxy_dynamic_keepalive 0;`

* **Context:** *http*

Sets the maximum number of idle connections each worker keeps across all dynamic targets. A value of `0` disables both the connection cache and [TLS session resumption](#proxy_ssl_session_reuse) for these targets.

#### proxy_dynamic_keepalive_requests

* **Syntax:** `proxy_dynamic_keepalive_requests number;`

* **Default:** `proxy_dynamic_keepalive_requests 1000;`

* **Context:** *http, server, location*

Sets the maximum number of requests per upstream connection. With `0` or `1`, each request opens a new connection and closes it after use. With `2` or more, a connection can be reused until it reaches the limit for the current location. The setting is inherited unless overridden.

#### proxy_dynamic_keepalive_time

* **Syntax:** `proxy_dynamic_keepalive_time time;`

* **Default:** `proxy_dynamic_keepalive_time 1h;`

* **Context:** *http*

Limits how long an upstream connection can be reused, measured from when it was opened.

#### proxy_dynamic_keepalive_timeout

* **Syntax:** `proxy_dynamic_keepalive_timeout time;`

* **Default:** `proxy_dynamic_keepalive_timeout 60s;`

* **Context:** *http*

Sets how long an unused upstream connection can remain in the cache.

### Upstream TLS session reuse and certificate loading

#### proxy_ssl_session_reuse

* **Syntax:** `proxy_ssl_session_reuse on | off;`

* **Default:** `proxy_ssl_session_reuse on;`

* **Context:** *http, server, location*

Controls whether a new connection to an HTTPS upstream can resume a TLS session. An already open connection needs no handshake and can still be reused when this directive is `off`.

For dynamically resolved HTTP/1.1 `proxy_pass` targets, each worker caches TLS sessions only when [`proxy_dynamic_keepalive`](#proxy_dynamic_keepalive) is nonzero.

Sessions are shared only when the TLS context, peer and local addresses, SNI, upstream TLS name and offered ALPN match. Connections using an upstream client certificate or a Lua upstream certificate or verification callback perform a full handshake.

#### proxy_ssl_certificate_load

* **Syntax:** `proxy_ssl_certificate_load default | runtime;`

* **Default:** `proxy_ssl_certificate_load default;`

* **Context:** *http, server, location*

Specifies when certificates and private keys configured by
`proxy_ssl_certificate` and `proxy_ssl_certificate_key` are loaded. In `default`
mode, files specified by constant paths are loaded during startup or reload.
In `runtime` mode, these files are loaded on demand when establishing upstream
TLS connections, in the same way as files specified by paths containing variables.

If either path contains variables, certificates and private keys are always
loaded on demand at runtime, regardless of the selected mode.
`proxy_ssl_certificate_cache` also applies to files loaded in `runtime` mode.
The setting is inherited unless overridden.

> `grpc_ssl_certificate_load`, `uwsgi_ssl_certificate_load`, and Stream `proxy_ssl_certificate_load` (`stream`, `server`) are also available with the same behavior.

### gRPC upstream extensions

The `$grpc_http_<name>` variables expose the final request headers sent to a gRPC upstream after applying `grpc_set_header`, passed client headers, and gRPC request filters. Header names are converted to lowercase with dashes represented by underscores. Multiple values are joined with a comma and space. `$grpc_http_host` exposes the final `:authority` value.

#### grpc_pass

* **Syntax:** `grpc_pass grpc://address[uri] | grpcs://address[uri];`

* **Default:** —

* **Context:** *location, if in location*

Refer to [grpc_pass](https://nginx.org/en/docs/http/ngx_http_grpc_module.html#grpc_pass) for the original directive behavior. Adds an optional upstream URI, with the URI replacement rules of [proxy_pass](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_pass). A value containing variables uses its evaluated URI directly.

```nginx
location /api/ {
    grpc_pass grpc://grpc_backend/package.Service/;
}
```

A request for `/api/Method?debug=1` is sent upstream with `:path` set to `/package.Service/Method?debug=1`.

#### grpc_method

* **Syntax:** `grpc_method string;`

* **Default:** `the client request method`

* **Context:** *http, server, location, when*

Specifies the method used for the gRPC upstream request. The value can contain variables. The evaluated value is used for both the gRPC `:method` pseudo-header and the upstream request method exposed to proxy filters. `grpc_set_header` cannot override `:method`.

```nginx
grpc_method POST;
```

### Conditional upstream directives

The upstream directives listed below support conditional configuration through `when` with `ngx_expr_module`. Conditional configuration does not change a directive's syntax or default value.

For directives that select one effective value, declarations are evaluated in configuration order: the first unconditional declaration or declaration with a matching condition wins. A conditional declaration does not take precedence merely because it has a condition, so put conditional cases before an unconditional fallback.

```nginx
expr long_read str_in $http_x_profile slow debug;

when long_read {
    proxy_read_timeout 120s;
}

proxy_read_timeout 30s;
```

For `proxy_redirect` and `proxy_cookie_domain`, `proxy_cookie_path`,
`proxy_cookie_flags`, `proxy_cookie_value`, and `proxy_cookie_max_age`, enabled
rules are checked in declaration order when processing the upstream response.
The previous configuration level is used only if no declaration at the current
level is enabled. A rule that does not match its target does not cause a fallback
to parent rules.

A matching `off` declaration stops subsequent rules of that directive without
changing the current target. It does not undo an earlier successful rewrite or
disable other cookie directives. Combining `off` and ordinary rules under the
same condition remains a configuration error, including across split blocks.
An explicit `proxy_redirect default` participates at its declaration position;
the implicit default is not an additional fallback after enabled rules miss.

The supported directives are listed below.

| Directive | Supported Directives |
| --- | --- |
| `*_buffering` | [`proxy_buffering`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_buffering), [`fastcgi_buffering`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_buffering), [`scgi_buffering`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_buffering), [`uwsgi_buffering`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_buffering) |
| `*_cache_background_update` | [`proxy_cache_background_update`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_background_update), [`fastcgi_cache_background_update`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_cache_background_update), [`scgi_cache_background_update`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_cache_background_update), [`uwsgi_cache_background_update`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_cache_background_update) |
| `*_cache_hide_cookies` | [`proxy_cache_hide_cookies`](#proxy_cache_hide_cookies), [`fastcgi_cache_hide_cookies`](#proxy_cache_hide_cookies), [`scgi_cache_hide_cookies`](#proxy_cache_hide_cookies), [`uwsgi_cache_hide_cookies`](#proxy_cache_hide_cookies) |
| `*_cache_lock` | [`proxy_cache_lock`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_lock), [`fastcgi_cache_lock`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_cache_lock), [`scgi_cache_lock`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_cache_lock), [`uwsgi_cache_lock`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_cache_lock) |
| `*_cache_lock_age` | [`proxy_cache_lock_age`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_lock_age), [`fastcgi_cache_lock_age`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_cache_lock_age), [`scgi_cache_lock_age`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_cache_lock_age), [`uwsgi_cache_lock_age`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_cache_lock_age) |
| `*_cache_lock_timeout` | [`proxy_cache_lock_timeout`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_lock_timeout), [`fastcgi_cache_lock_timeout`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_cache_lock_timeout), [`scgi_cache_lock_timeout`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_cache_lock_timeout), [`uwsgi_cache_lock_timeout`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_cache_lock_timeout) |
| `*_cache_max_length` | [`proxy_cache_max_length`](#proxy_cache_max_length), [`fastcgi_cache_max_length`](#proxy_cache_max_length), [`scgi_cache_max_length`](#proxy_cache_max_length), [`uwsgi_cache_max_length`](#proxy_cache_max_length) |
| `*_cache_max_range_offset` | [`proxy_cache_max_range_offset`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_max_range_offset), [`fastcgi_cache_max_range_offset`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_cache_max_range_offset), [`scgi_cache_max_range_offset`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_cache_max_range_offset), [`uwsgi_cache_max_range_offset`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_cache_max_range_offset) |
| `*_cache_methods` | [`proxy_cache_methods`](#proxy_cache_methods), [`fastcgi_cache_methods`](#proxy_cache_methods), [`scgi_cache_methods`](#proxy_cache_methods), [`uwsgi_cache_methods`](#proxy_cache_methods) |
| `*_cache_min_length` | [`proxy_cache_min_length`](#proxy_cache_min_length), [`fastcgi_cache_min_length`](#proxy_cache_min_length), [`scgi_cache_min_length`](#proxy_cache_min_length), [`uwsgi_cache_min_length`](#proxy_cache_min_length) |
| `*_cache_min_uses` | [`proxy_cache_min_uses`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_min_uses), [`fastcgi_cache_min_uses`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_cache_min_uses), [`scgi_cache_min_uses`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_cache_min_uses), [`uwsgi_cache_min_uses`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_cache_min_uses) |
| `*_cache_use_stale` | [`proxy_cache_use_stale`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_use_stale), [`fastcgi_cache_use_stale`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_cache_use_stale), [`scgi_cache_use_stale`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_cache_use_stale), [`uwsgi_cache_use_stale`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_cache_use_stale) |
| `*_cache_vary` | [`proxy_cache_vary`](#proxy_cache_vary), [`fastcgi_cache_vary`](#proxy_cache_vary), [`scgi_cache_vary`](#proxy_cache_vary), [`uwsgi_cache_vary`](#proxy_cache_vary) |
| `*_connect_timeout` | [`proxy_connect_timeout`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_connect_timeout) ([Stream](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_connect_timeout)), [`fastcgi_connect_timeout`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_connect_timeout), [`scgi_connect_timeout`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_connect_timeout), [`uwsgi_connect_timeout`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_connect_timeout), [`grpc_connect_timeout`](https://nginx.org/en/docs/http/ngx_http_grpc_module.html#grpc_connect_timeout), [`memcached_connect_timeout`](https://nginx.org/en/docs/http/ngx_http_memcached_module.html#memcached_connect_timeout), [`tunnel_connect_timeout`](https://nginx.org/en/docs/http/ngx_http_tunnel_module.html#tunnel_connect_timeout), [`memc_connect_timeout`](https://github.com/openresty/memc-nginx-module#memc_connect_timeout), [`redis_connect_timeout`](https://github.com/openresty/redis-nginx-module), [`redis2_connect_timeout`](https://github.com/openresty/redis2-nginx-module#redis2_connect_timeout), [`drizzle_connect_timeout`](https://github.com/openresty/drizzle-nginx-module#drizzle_connect_timeout), [`postgres_connect_timeout`](https://github.com/openresty/ngx_postgres#postgres_connect_timeout) |
| `proxy_cookie_domain` | [`proxy_cookie_domain`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cookie_domain) |
| `proxy_cookie_flags` | [`proxy_cookie_flags`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cookie_flags) |
| `proxy_cookie_max_age` | [`proxy_cookie_max_age`](#proxy_cookie_max_age) |
| `proxy_cookie_path` | [`proxy_cookie_path`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cookie_path) |
| `proxy_cookie_value` | [`proxy_cookie_value`](#proxy_cookie_value) |
| `*_force_ranges` | [`proxy_force_ranges`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_force_ranges), [`fastcgi_force_ranges`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_force_ranges), [`scgi_force_ranges`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_force_ranges), [`uwsgi_force_ranges`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_force_ranges) |
| `*_hide_cookie` | [`proxy_hide_cookie`](#proxy_hide_cookie), [`fastcgi_hide_cookie`](#proxy_hide_cookie), [`scgi_hide_cookie`](#proxy_hide_cookie), [`uwsgi_hide_cookie`](#proxy_hide_cookie) |
| `proxy_http_version` | [`proxy_http_version`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_http_version) |
| `*_ignore_cache_control` | [`proxy_ignore_cache_control`](#proxy_ignore_cache_control), [`fastcgi_ignore_cache_control`](#proxy_ignore_cache_control), [`scgi_ignore_cache_control`](#proxy_ignore_cache_control), [`uwsgi_ignore_cache_control`](#proxy_ignore_cache_control) |
| `*_ignore_client_abort` | [`proxy_ignore_client_abort`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ignore_client_abort), [`fastcgi_ignore_client_abort`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_ignore_client_abort), [`scgi_ignore_client_abort`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_ignore_client_abort), [`uwsgi_ignore_client_abort`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_ignore_client_abort), [`memc_ignore_client_abort`](https://github.com/openresty/memc-nginx-module#memc_ignore_client_abort) |
| `*_ignore_headers` | [`proxy_ignore_headers`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ignore_headers), [`fastcgi_ignore_headers`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_ignore_headers), [`scgi_ignore_headers`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_ignore_headers), [`uwsgi_ignore_headers`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_ignore_headers), [`grpc_ignore_headers`](https://nginx.org/en/docs/http/ngx_http_grpc_module.html#grpc_ignore_headers) |
| `*_limit_rate` | [`proxy_limit_rate`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_limit_rate), [`fastcgi_limit_rate`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_limit_rate), [`scgi_limit_rate`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_limit_rate), [`uwsgi_limit_rate`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_limit_rate) |
| `*_method` | [`proxy_method`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_method), [`grpc_method`](#grpc_method) |
| `*_next_upstream` | [`proxy_next_upstream`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_next_upstream) ([Stream](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_next_upstream)), [`fastcgi_next_upstream`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_next_upstream), [`scgi_next_upstream`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_next_upstream), [`uwsgi_next_upstream`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_next_upstream), [`grpc_next_upstream`](https://nginx.org/en/docs/http/ngx_http_grpc_module.html#grpc_next_upstream), [`memcached_next_upstream`](https://nginx.org/en/docs/http/ngx_http_memcached_module.html#memcached_next_upstream), [`tunnel_next_upstream`](https://nginx.org/en/docs/http/ngx_http_tunnel_module.html#tunnel_next_upstream), [`memc_next_upstream`](https://github.com/openresty/memc-nginx-module), [`redis_next_upstream`](https://github.com/openresty/redis-nginx-module), [`redis2_next_upstream`](https://github.com/openresty/redis2-nginx-module#redis2_next_upstream) |
| `*_next_upstream_timeout` | [`proxy_next_upstream_timeout`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_next_upstream_timeout) ([Stream](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_next_upstream_timeout)), [`fastcgi_next_upstream_timeout`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_next_upstream_timeout), [`scgi_next_upstream_timeout`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_next_upstream_timeout), [`uwsgi_next_upstream_timeout`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_next_upstream_timeout), [`grpc_next_upstream_timeout`](https://nginx.org/en/docs/http/ngx_http_grpc_module.html#grpc_next_upstream_timeout), [`memcached_next_upstream_timeout`](https://nginx.org/en/docs/http/ngx_http_memcached_module.html#memcached_next_upstream_timeout), [`tunnel_next_upstream_timeout`](https://nginx.org/en/docs/http/ngx_http_tunnel_module.html#tunnel_next_upstream_timeout), [`redis_next_upstream_timeout`](https://github.com/openresty/redis-nginx-module) |
| `*_next_upstream_tries` | [`proxy_next_upstream_tries`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_next_upstream_tries) ([Stream](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_next_upstream_tries)), [`fastcgi_next_upstream_tries`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_next_upstream_tries), [`scgi_next_upstream_tries`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_next_upstream_tries), [`uwsgi_next_upstream_tries`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_next_upstream_tries), [`grpc_next_upstream_tries`](https://nginx.org/en/docs/http/ngx_http_grpc_module.html#grpc_next_upstream_tries), [`memcached_next_upstream_tries`](https://nginx.org/en/docs/http/ngx_http_memcached_module.html#memcached_next_upstream_tries), [`tunnel_next_upstream_tries`](https://nginx.org/en/docs/http/ngx_http_tunnel_module.html#tunnel_next_upstream_tries), [`redis_next_upstream_tries`](https://github.com/openresty/redis-nginx-module) |
| `*_pass_request_body` | [`proxy_pass_request_body`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_pass_request_body), [`fastcgi_pass_request_body`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_pass_request_body), [`scgi_pass_request_body`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_pass_request_body), [`uwsgi_pass_request_body`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_pass_request_body) |
| `*_pass_request_headers` | [`proxy_pass_request_headers`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_pass_request_headers), [`fastcgi_pass_request_headers`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_pass_request_headers), [`scgi_pass_request_headers`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_pass_request_headers), [`uwsgi_pass_request_headers`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_pass_request_headers) |
| `*_read_timeout` | [`proxy_read_timeout`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_read_timeout), [`fastcgi_read_timeout`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_read_timeout), [`scgi_read_timeout`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_read_timeout), [`uwsgi_read_timeout`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_read_timeout), [`grpc_read_timeout`](https://nginx.org/en/docs/http/ngx_http_grpc_module.html#grpc_read_timeout), [`memcached_read_timeout`](https://nginx.org/en/docs/http/ngx_http_memcached_module.html#memcached_read_timeout), [`tunnel_read_timeout`](https://nginx.org/en/docs/http/ngx_http_tunnel_module.html#tunnel_read_timeout), [`memc_read_timeout`](https://github.com/openresty/memc-nginx-module#memc_read_timeout), [`redis_read_timeout`](https://github.com/openresty/redis-nginx-module), [`redis2_read_timeout`](https://github.com/openresty/redis2-nginx-module#redis2_read_timeout) |
| `proxy_redirect` | [`proxy_redirect`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_redirect) |
| `*_request_buffering` | [`proxy_request_buffering`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_request_buffering), [`fastcgi_request_buffering`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_request_buffering), [`scgi_request_buffering`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_request_buffering), [`uwsgi_request_buffering`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_request_buffering) |
| `postgres_result_timeout` | [`postgres_result_timeout`](https://github.com/openresty/ngx_postgres#postgres_result_timeout) |
| `drizzle_send_query_timeout` | [`drizzle_send_query_timeout`](https://github.com/openresty/drizzle-nginx-module#drizzle_send_query_timeout) |
| `*_send_timeout` | [`proxy_send_timeout`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_send_timeout), [`fastcgi_send_timeout`](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_send_timeout), [`scgi_send_timeout`](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_send_timeout), [`uwsgi_send_timeout`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_send_timeout), [`grpc_send_timeout`](https://nginx.org/en/docs/http/ngx_http_grpc_module.html#grpc_send_timeout), [`memcached_send_timeout`](https://nginx.org/en/docs/http/ngx_http_memcached_module.html#memcached_send_timeout), [`tunnel_send_timeout`](https://nginx.org/en/docs/http/ngx_http_tunnel_module.html#tunnel_send_timeout), [`memc_send_timeout`](https://github.com/openresty/memc-nginx-module#memc_send_timeout), [`redis_send_timeout`](https://github.com/openresty/redis-nginx-module), [`redis2_send_timeout`](https://github.com/openresty/redis2-nginx-module#redis2_send_timeout) |
| `*_ssl_name` | [`proxy_ssl_name`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_name) ([Stream](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_name)), [`uwsgi_ssl_name`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_ssl_name), [`grpc_ssl_name`](https://nginx.org/en/docs/http/ngx_http_grpc_module.html#grpc_ssl_name) |
| `*_ssl_server_name` | [`proxy_ssl_server_name`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_server_name) ([Stream](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_ssl_server_name)), [`uwsgi_ssl_server_name`](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_ssl_server_name), [`grpc_ssl_server_name`](https://nginx.org/en/docs/http/ngx_http_grpc_module.html#grpc_ssl_server_name) |
| `proxy_timeout` | [`proxy_timeout`](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_timeout) (Stream) |

> `drizzle_*` and `postgres_*` patches are applied to the OpenResty source tree, though `drizzle-nginx-module` and `ngx_postgres` are not enabled in the default image build.

### Support for inheritance in "proxy_set_header" and its friends

Refer to [proxy_set_header](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header), [grpc_set_header](https://nginx.org/en/docs/http/ngx_http_grpc_module.html#grpc_set_header), [fastcgi_param](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_param), [scgi_param](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_param), and [uwsgi_param](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_param) for the original directive behavior. The switches below allow declarations to be merged with those inherited from the previous configuration level.

The extension is based on [[PATCH] Added merge inheritance to proxy_set_header](https://mailman.nginx.org/pipermail/nginx-devel/2023-November/XUGFHDLSLRTFLWIBYPSE7LTXFJHNZE3E.html).

#### proxy_set_header_inherit

* **Syntax:** `proxy_set_header_inherit on | off;`

* **Default:** `proxy_set_header_inherit off;`

* **Context:** *http, server, location*

Allows the merge inheritance of proxy_set_header in receiving contexts.

> grpc_set_header_inherit is also available.

#### fastcgi_param_inherit

* **Syntax:** `fastcgi_param_inherit on | off;`

* **Default:** `fastcgi_param_inherit off;`

* **Context:** *http, server, location*

Allows the merge inheritance of fastcgi_param in receiving contexts.

> scgi_param_inherit and uwsgi_param_inherit are also available.

### Upstream cookie handling

Refer to [proxy_cookie_domain](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cookie_domain), [proxy_cookie_flags](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cookie_flags), and [proxy_cookie_path](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cookie_path) for the original directive behavior. The directives below add cookie value and expiration rewriting.

#### proxy_cookie_value

* **Syntax:** `proxy_cookie_value off;`

* **Syntax:** `proxy_cookie_value cookie value replacement;`

* **Default:** `proxy_cookie_value off;`

* **Context:** *http, server, location, when*

Rewrites the value of a cookie in a proxied response. Plain cookie names are matched case-insensitively and can contain variables. A cookie name starting with `~` is treated as a case-insensitive regular expression.

For a plain `value`, the matching prefix is replaced and the rest of the cookie value is preserved. A value starting with `~` uses a case-sensitive regular expression, while `~*` uses a case-insensitive regular expression. The `replacement` can contain variables and can reference captures from the value regular expression.

A bare value such as `sid` is a cookie with an empty name and the value `sid`.
It is distinct from `sid=`, which has the name `sid` and an empty value.
Use `""` as the cookie name to match nameless cookies consistently in
`proxy_hide_cookie`, `proxy_cookie_value`, `proxy_cookie_max_age`, and
`proxy_cookie_flags`. Rewriting retains the bare or `=value` form; an empty
name with an empty replacement value is serialized as `=`.

```nginx
proxy_cookie_value sessionid old- new-;
proxy_cookie_value ~^session_ ~*^old-(.+)$ new-$1;
```

Several `proxy_cookie_value` directives can be configured at the same level.
The first rule matching both the cookie name and value is selected. A value
mismatch continues to the next rule; a successful rewrite is not processed
again by subsequent rules. The `off` parameter cancels rules inherited from
the previous configuration level.

#### proxy_cookie_max_age

* **Syntax:** `proxy_cookie_max_age off;`

* **Syntax:** `proxy_cookie_max_age cookie time;`

* **Default:** `proxy_cookie_max_age off;`

* **Context:** *http, server, location, when*

Sets the expiration time of a cookie in a proxied response. Existing `Max-Age` and `Expires` attributes are rewritten; if neither attribute is present, a `Max-Age` attribute is added. The time supports nginx time units such as `30m` and `1h`.

Plain cookie names are matched case-insensitively and can contain variables. A cookie name starting with `~` is treated as a case-insensitive regular expression.

```nginx
proxy_cookie_max_age sessionid 1h;
proxy_cookie_max_age ~^session_ 30m;
```

Several `proxy_cookie_max_age` directives can be configured at the same level. The first rule with a matching cookie name is selected. The `off` parameter cancels rules inherited from the previous configuration level.

The cookie directives above, as well as the native proxy cookie directives, support conditional configuration through `when` as listed in the conditional upstream directive table.

This bundle also adds controls for hiding upstream cookies by name and suppressing cached `Set-Cookie` fields.

#### proxy_hide_cookie

* **Syntax:** `proxy_hide_cookie cookie;`

* **Default:** —

* **Context:** *http, server, location, when*

Sets "Set-Cookie" fields that will not be passed by cookie name.

All unconditional declarations and declarations with matching `when` conditions
at the current level are checked in declaration order. Declarations from the
previous level are used only when none at the current level are enabled; a
cookie name mismatch does not cause a fallback to the previous level.

See also the [proxy_hide_header](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_hide_header) directive.

> fastcgi_hide_cookie, scgi_hide_cookie and uwsgi_hide_cookie directives are also available.

#### proxy_cache_hide_cookies

* **Syntax:** `proxy_cache_hide_cookies on | off;`

* **Default:** `proxy_cache_hide_cookies off;`

* **Context:** *http, server, location, when*

Prevents Set-Cookie headers from being passed when the response is served from cache.

> fastcgi_cache_hide_cookies, scgi_cache_hide_cookies and uwsgi_cache_hide_cookies directives are also available.

### Proxy cache locking

These directives extend `proxy_cache_lock` to let waiting requests read a response as it is cached, coordinate refreshes of expired entries, and control how often waiters check for progress.

#### proxy_cache_lock_early_read

* **Syntax:** `proxy_cache_lock_early_read on | off;`

* **Default:** `proxy_cache_lock_early_read off;`

* **Context:** *http, server, location, when*

Allows a request waiting for [proxy_cache_lock](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_lock) to read a response while its cache file is being written, including across workers. Requires proxy buffering and `use_temp_path=off` on a local file system. The lock timeout applies until the reader joins the fill.

Eligible responses are fixed-length `200` and single-range `206` responses without `Vary`, `Set-Cookie`, or `Content-Encoding`. Cache partial responses under a key that distinguishes ranges. When using slice, include `$slice_range` in the key as described in the [slice module documentation](https://nginx.org/en/docs/http/ngx_http_slice_module.html#slice). Authenticated, cookie-bearing and conditional requests use the regular cache path. A reader that joins a fill reports `MISS`; a subsequent hit reports `HIT`.

The shared temporary file design is based on [CDN77’s patch series](https://mailman.nginx.org/pipermail/nginx-devel/2022-January/7L5VS5E2RS4GG3GQF3H24IKS7QLZYFVV.html) by Jiří Setnička and Jan Prachař.

Early reads with cache purge require support for in-flight invalidation. A URL or key purge fences in-flight reads for the corresponding namespace and URL. A broader purge, or a reader that falls outside the retained purge history, can interrupt other in-flight reads.

#### proxy_cache_lock_expired

* **Syntax:** `proxy_cache_lock_expired on | off;`

* **Default:** `proxy_cache_lock_expired off;`

* **Context:** *http, server, location, when*

Extends [proxy_cache_lock](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_lock) to expired responses. Requests that cannot use the stale response wait for the first request to refresh it. A request that times out is passed upstream without writing its response to the cache.

Based on a [patch by Elliot Thomas](https://mailman.nginx.org/pipermail/nginx-devel/2019-June/012302.html).

#### proxy_cache_lock_poll_interval

* **Syntax:** `proxy_cache_lock_poll_interval time;`

* **Default:** `proxy_cache_lock_poll_interval 500ms;`

* **Context:** *http, server, location, when*

Sets the maximum interval between checks of a cache lock or an in-progress cache file. The interval must be greater than zero. When early readers share a timer, the shortest interval applies.

Based on a [proposal by Nejc Lovrencic](https://mailman.nginx.org/pipermail/nginx-devel/2024-March/XZ77NIM4V27W44Z75PRHCR6OA56SYOFT.html).

### Persistent cache zones

#### proxy_cache_path

Refer to [proxy_cache_path](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_path), [fastcgi_cache_path](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_cache_path), [scgi_cache_path](https://nginx.org/en/docs/http/ngx_http_scgi_module.html#scgi_cache_path), and [uwsgi_cache_path](https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html#uwsgi_cache_path) for the original directive behavior.

The added `keys_state=file` parameter saves the cache keys zone on graceful shutdown and restores it on the next startup:

```nginx
proxy_cache_path /var/cache/nginx/content
                 keys_zone=content:10m
                 keys_state=/var/lib/nginx/content.zone;
```

Use a separate state file for each zone and keep its configured size
unchanged when restoring it. The state directory must exist and be writable
by the nginx master process. A reload keeps the live zone; a graceful stop
such as `nginx -s quit` saves it. `SIGKILL` does not save a snapshot. An incompatible keys-zone snapshot is renamed with the `.old` suffix. Cached response files remain usable.

`fastcgi_cache_path`, `scgi_cache_path`, and `uwsgi_cache_path` support
the same parameter. Shared-memory persistence is ported from [Angie’s shared-zone snapshots](https://github.com/webserver-llc/angie/commit/09bd7dc6dc0c10f68713a1f9153ca92e2c91b257) and [cache zone restore](https://github.com/webserver-llc/angie/commit/4cebcf43a911eb4531f7365c3c23babfd99dd371) by Vladimir Khomutov.

### Upstream cache control

This bundle extends nginx’s upstream caching behavior as follows:

* `CDN-Cache-Control` accepts the same directives as `Cache-Control`. When nonempty, it takes precedence over `Cache-Control`, `Expires`, and `Pragma`.
* `Pragma: no-cache` is treated as `Cache-Control: no-cache`.
* Responses with `no-cache`, `max-age=0`, or `s-maxage=0` can be stored but are immediately stale.
* `no-cache`, `s-maxage`, `must-revalidate`, and `proxy-revalidate` require revalidation before a stale response can be reused.
* `no-store` and `private` prevent storage unless the corresponding directive is ignored.

#### proxy_ignore_cache_control

* **Syntax:** `proxy_ignore_cache_control field ...;`

* **Default:** —

* **Context:** *http, server, location, when*

Ignores the specified directives in `CDN-Cache-Control` or `Cache-Control`: `no-cache`, `no-store`, `private`, `max-age`, `s-maxage`, `stale-while-revalidate`, `stale-if-error`, `must-revalidate`, or `proxy-revalidate`. To ignore an entire header, use `proxy_ignore_headers`.

> fastcgi_ignore_cache_control, scgi_ignore_cache_control and uwsgi_ignore_cache_control directives are also available.

#### proxy_ignore_headers

* **Syntax:** `proxy_ignore_headers field ...;`

* **Default:** —

* **Context:** *http, server, location, when*

Refer to [proxy_ignore_headers](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ignore_headers) for the original directive behavior.

The directive also accepts `CDN-Cache-Control` and `Pragma`.

> fastcgi_ignore_headers, scgi_ignore_headers and uwsgi_ignore_headers directives are also available.

#### proxy_cache_min_age

* **Syntax:** `proxy_cache_min_age time;`

* **Default:** `proxy_cache_min_age 0s;`

* **Context:** *http, server, location*

Sets the minimum lifetime for a positive `max-age` or `s-maxage` in `CDN-Cache-Control` or `Cache-Control`. The response header is passed unchanged. The `time` parameter can contain variables.

> fastcgi_cache_min_age, scgi_cache_min_age and uwsgi_cache_min_age directives are also available.

#### proxy_cache_stale_if_error

* **Syntax:** `proxy_cache_stale_if_error time;`

* **Default:** `proxy_cache_stale_if_error 0s;`

* **Context:** *http, server, location*

Sets the default `stale-if-error` interval. During this interval a stale response may be served on error. The parameters of [proxy_cache_use_stale](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_use_stale) take precedence. The `time` parameter can contain variables.

> fastcgi_cache_stale_if_error, scgi_cache_stale_if_error and uwsgi_cache_stale_if_error directives are also available.

#### proxy_cache_stale_while_revalidate

* **Syntax:** `proxy_cache_stale_while_revalidate time;`

* **Default:** `proxy_cache_stale_while_revalidate 0s;`

* **Context:** *http, server, location*

Sets the default `stale-while-revalidate` interval. During this interval a stale response may be served while it is being updated. The parameters of [proxy_cache_use_stale](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_use_stale) take precedence. The `time` parameter can contain variables.

> fastcgi_cache_stale_while_revalidate, scgi_cache_stale_while_revalidate and uwsgi_cache_stale_while_revalidate directives are also available.

#### proxy_cache_methods

* **Syntax:** `proxy_cache_methods method ...;`

* **Default:** `proxy_cache_methods GET HEAD;`

* **Context:** *http, server, location, when*

Specifies which request methods allow a response to be cached. Supported methods are `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `MKCOL`, `COPY`, `MOVE`, `OPTIONS`, `PROPFIND`, `PROPPATCH`, `LOCK`, `UNLOCK`, and `PATCH`. `GET` and `HEAD` methods are always added to the list, though it is recommended to specify them explicitly.

A cache hit skips the upstream operation. Enable additional methods only where this is intended. If the response depends on the method or request body, the cache key must distinguish those requests.

> fastcgi_cache_methods, scgi_cache_methods, and uwsgi_cache_methods use the same syntax, defaults, and contexts.

#### proxy_cache_types

* **Syntax:** `proxy_cache_types mime-type ...;`

* **Default:** `proxy_cache_types *;`

* **Context:** *http, server, location*

Enables upstream cache with the specified MIME types in addition to “text/html”. The special value “*” matches any MIME type.

> fastcgi_cache_types, scgi_cache_types and uwsgi_cache_types directives are also available.

#### proxy_cache_valid

* **Syntax:** `proxy_cache_valid [code ...] time;`

* **Default:** —

* **Context:** *http, server, location*

Refer to [proxy_cache_valid](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_valid) for the original directive behavior.

The `time` parameter can contain variables.

#### proxy_cache_vary

* **Syntax:** `proxy_cache_vary on | off | string;`

* **Default:** `proxy_cache_vary on;`

* **Context:** *http, server, location, when*

Enables or disables `Vary` header handling for upstream cache.

The string parameter can be used to explicitly specify one or more header names to vary on, instead of relying on the upstream response's `Vary` header. An empty string disables the `Vary` header handling. The parameter value can contain variables.

```nginx
proxy_cache_vary Test-Header;
```
The cache will be differentiated by the value of the `Test-Header` request header.

```nginx
proxy_cache_vary "Test-Header-A, Test-Header-B";
```
The cache will be differentiated based on the values of **both** `Test-Header-A` and `Test-Header-B`.

Note that this directive only affects upstream cache, not the response headers sent to the client. If you want to also modify the `Vary` response header, use the `proxy_hide_header` and `add_header` directives.

> fastcgi_cache_vary, scgi_cache_vary and uwsgi_cache_vary directives are also available.

#### proxy_cache_min_length

* **Syntax:** `proxy_cache_min_length size;`

* **Default:** `proxy_cache_min_length 0;`

* **Context:** *http, server, location, when*

Specifies the minimum response length that can be cached. Only the size of Content-Length header is checked. This directive will be ignored for chunked responses or responses with neither Content-Length header nor Transfer-Encoding header.

> fastcgi_cache_min_length, scgi_cache_min_length, uwsgi_cache_min_length directives are also available.

#### proxy_cache_max_length

* **Syntax:** `proxy_cache_max_length size;`

* **Default:** `proxy_cache_max_length 0;`

* **Context:** *http, server, location, when*

Specifies the maximum response length that can be cached. Only the size of Content-Length header is checked. This directive will be ignored for chunked responses or responses with neither Content-Length header nor Transfer-Encoding header. The zero value disables maximum cache size limiting.

> fastcgi_cache_max_length, scgi_cache_max_length, uwsgi_cache_max_length directives are also available.

[Back to TOC](#table-of-contents)

## Upstream

### Upstream errors

The `$upstream_error` variable reports the result of every upstream attempt.
Its sequence is aligned with `$upstream_status`: commas separate attempts and
colons separate upstream groups. A successful attempt is represented by
`ERR_NONE`, so a failed retry followed by success can be reported as:

```text
$upstream_status: 502, 200
$upstream_error: ERR_CONNECT_FAILED, ERR_NONE
$upstream_last_error: ERR_NONE
```

The `$upstream_last_error` variable reports the last value in that sequence;
it does not maintain a separate error state. Failures that occur before an
upstream state is created are retained and included in the same sequence.

| Value | Description |
| --- | --- |
| **ERR_NONE** | No upstream error was recorded. The attempt completed successfully. |
| **ERR_UNDEFINED** | Missing upstream configuration. |
| **ERR_INVALID_URL** | The upstream URL, port, scheme, or request URI is invalid. |
| **ERR_NO_RESOLVER** | A hostname must be resolved at runtime, but no resolver is configured. |
| **ERR_SSL_CERT_LOAD_FAILED** | Loading the client SSL certificate or private key for the upstream connection failed. |
| **ERR_INVALID_PROTOCOL_PARAMETER** | A protocol parameter, method, URI, header, SSL name, or similar request value is invalid or too large. |
| **ERR_RESOLVE_TIMEOUT** | Resolving the upstream hostname timed out. |
| **ERR_RESOLVE_FAILED** | Resolving the upstream hostname failed for a reason other than a timeout. |
| **ERR_NO_LIVE_PEER** | No live peer is available in the selected upstream group. |
| **ERR_CONNECT_TIMEOUT** | Establishing a connection to the upstream server timed out. |
| **ERR_CONNECT_FAILED** | Establishing a connection to the upstream server failed. |
| **ERR_SSL_HANDSHAKE_TIMEOUT** | The SSL handshake with the upstream server timed out. |
| **ERR_SSL_HANDSHAKE_FAILED** | The SSL handshake with the upstream server failed for a reason other than a timeout or certificate validation error. |
| **ERR_SSL_INVALID_CERT** | The upstream SSL certificate failed verification or did not match the configured SSL name. |
| **ERR_WRITE_TIMEOUT** | Writing the request to the upstream server timed out. |
| **ERR_WRITE_FAILED** | Writing the request to the upstream server failed for a reason other than a timeout. |
| **ERR_READ_TIMEOUT** | Reading the response from the upstream server timed out. |
| **ERR_READ_FAILED** | Reading the response from the upstream server failed for a reason other than a timeout or connection reset. |
| **ERR_CONNECTION_RESET** | The upstream server reset or aborted the connection. |
| **ERR_PREMATURELY_CLOSED** | The upstream server closed the connection before sending a complete response. |
| **ERR_HEADER_TOO_LARGE** | The upstream response header exceeded the available header buffer size. |
| **ERR_INVALID_HEADER** | The upstream server returned a malformed or otherwise invalid response header, or a cached upstream response contains an invalid header. |
| **ERR_INVALID_RESPONSE** | The upstream server returned a malformed or incompatible protocol response. |
| **ERR_INTERNAL_ERROR** | An internal error occurred while creating or processing the upstream request. |

### Upstream variables

Available in Stream.

| Variable                | Description |
| ---                     | ---         |
| **$upstream_status**    | Keeps status of the upstream connection. For multiple connection attempts, values are separated by commas and colons like addresses in the $upstream_addr variable. If no status is available, a dash ("-") is shown. |

[Back to TOC](#table-of-contents)

## Slice Filter

### Conditional slicing and bypass

#### slice

* **Syntax:** `slice on | off;`

* **Default:** `slice off;`

* **Context:** *http, server, location, when*

Refer to [slice](https://nginx.org/en/docs/http/ngx_http_slice_module.html#slice) for the original directive behavior. The original size argument is moved to `slice_size`. This directive accepts `on` or `off` and supports conditional configuration through `when`.

When slicing is enabled, multipart byte-range requests are supported, including reordered and overlapping ranges. Design references: [Jayce’s analysis of multi-range requests with slice](https://jayce.github.io/public/posts/nginx/multi-ranges-with-slice/) and [DenizUgur’s prototype](https://github.com/DenizUgur/nginx/tree/770ec4f193bd7e8f90ea6c2ccb05ccf78355acfa).

Background cache updates retain the range of the slice being refreshed. Based on a [patch by J Carter](https://mailman.nginx.org/pipermail/nginx-devel/2024-June/M4X5EZSRTQQ6HQ5BAOBFPM7DL5QWEAZ7.html).

#### slice_size

* **Syntax:** `slice_size size;`

* **Default:** `slice_size 0;`

* **Context:** *http, server, location*

Sets the size of each slice, using the size syntax of the original [slice](https://nginx.org/en/docs/http/ngx_http_slice_module.html#slice) directive. A value of `0` disables slicing regardless of the selected `slice` value.

#### slice_bypass

* **Syntax:** `slice_bypass $variable;`

* **Default:** —

* **Context:** *http, server, location*

Disables slicing for the current request when the configured complex value, usually a variable, evaluates to a nonempty value other than `0`.

### Slice response validation

#### slice_verify_etag

* **Syntax:** `slice_verify_etag on | off;`

* **Default:** `slice_verify_etag on;`

* **Context:** *http, server, location*

Controls ETag consistency verification between slice responses. A mismatch terminates the request and records an error.

#### slice_verify_last_modified

* **Syntax:** `slice_verify_last_modified on | off;`

* **Default:** `slice_verify_last_modified off;`

* **Context:** *http, server, location*

Controls Last-Modified consistency verification between slice responses. A mismatch terminates the request and records an error.

### Slice errors

The `$slice_error` variable reports the first error recorded by the slice
filter. The main request and its slice subrequests share this state, so the
value remains available in the main request's access log after a subrequest
fails. It returns `ERR_NONE` when no slice filter error was recorded and is
not found when slice processing was not entered.

| Value | Description |
| --- | --- |
| **ERR_NONE** | No slice filter error was recorded. |
| **ERR_UNEXPECTED_STATUS** | A slice subrequest returned a status other than `206`. |
| **ERR_ETAG_MISMATCH** | The ETag changed between slice responses. |
| **ERR_LAST_MODIFIED_MISMATCH** | The Last-Modified value changed between slice responses. |
| **ERR_INVALID_RANGE** | The slice response contained an invalid `Content-Range` header. |
| **ERR_NO_COMPLETE_LENGTH** | The `Content-Range` header did not include a complete response length. |
| **ERR_UNEXPECTED_RANGE** | The returned range did not match the requested slice. |
| **ERR_MISSING_RESPONSE** | The slice body completed without an active slice response. |
| **ERR_SUBREQUEST_FAILED** | Creating the next slice subrequest failed. |

[Back to TOC](#table-of-contents)

## Sub Filter

### Conditional response substitution

#### sub_filter

* **Syntax:** `sub_filter string replacement;`

* **Default:** —

* **Context:** *http, server, location, when*

Refer to [sub_filter](https://nginx.org/en/docs/http/ngx_http_sub_module.html#sub_filter) for the original directive behavior. Define conditions with `ngx_expr_module` and place conditional replacement pairs in `when` blocks.

```nginx
expr replace_origin str_eq $upstream_type origin;

when replace_origin {
    sub_filter http://origin.example https://www.example.com;
    sub_filter origin.example www.example.com;
}

sub_filter_once off;
```

The previous configuration level is used when the current level has no pairs or all of its `when` conditions are false. Otherwise, its unconditional pairs and pairs with matching conditions form the replacement set. A search string that is absent from the response or evaluates to an empty value does not cause a fallback to parent pairs; an empty replacement removes the matching text.

[Back to TOC](#table-of-contents)

## Real IP

### Configuring real client IP with multiple request headers

#### real_ip_header

* **Syntax:** `real_ip_header field | X-Real-IP | X-Forwarded-For | proxy_protocol [...];`

* **Default:** `real_ip_header X-Real-IP;`

* **Context:** *http, server, location*

Refer to [real_ip_header](https://nginx.org/en/docs/http/ngx_http_realip_module.html#real_ip_header) for the original directive behavior. Adds support for multiple sources, checked in configuration order. The first source containing a valid address is used:

```nginx
real_ip_header X-Real-IP Cdn-Src-Ip X-Forwarded-For;
```
The connection peer must be trusted by [set_real_ip_from](https://nginx.org/en/docs/http/ngx_http_realip_module.html#set_real_ip_from). Comma-separated addresses in all header fields follow [real_ip_recursive](https://nginx.org/en/docs/http/ngx_http_realip_module.html#real_ip_recursive). Once an address is obtained, the remaining sources are not checked. `X-Forwarded-For` processes multiple header lines; other fields use the first matching line.

Repeated directives append sources in declaration order. Sources are inherited only when no `real_ip_header` directive is configured at the current level.

[Back to TOC](#table-of-contents)

## Rewrite

The original work is from [SEnginx](https://github.com/NeusoftSecurity/SEnginx) and [nginx-if](https://github.com/pei-jikui/nginx-if).

Refer to [if](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html#if) for the original directive behavior. The extensions below add operators, combined conditions, and control-flow directives.

### Extended conditional expressions

#### if

Adds the following operators to [if](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html#if):
* `<`
* `>`
* `==` (numeric equality)
* `!<` or `>=`
* `!>` or `<=`
* `^~` (starts with) or `!^~` (does not start with)
* `~$` (ends with) or `!~$` (does not end with)

The numeric comparison operators support decimals and negative numbers. Non-numeric input always evaluates to false.

* **Syntax:** `if (conditions) {...}`

* **Default:** —

* **Context:** *server, location*

Refer to [if](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html#if) for the original directive behavior. Adds `&&`, `||`, and parentheses for combining conditions.

Example:
```nginx
if ($remote_addr = 192.168.1.1 && ($http_user_agent ~ Mozilla || $server_port > 808)) {
    return 404;
}
```

**Known limitations:**

1. All sub-conditions are evaluated first before calculating the expression result. This is different from the sub-condition processing logic of general programming languages.

2. Due to the limitations of nginx script engine, if you use regular capture, you will only get the capture group of the last matching regular expression.

### Conditional branching and named jumps

#### elif

* **Syntax:** `elif (conditions) {...}`

* **Default:** —

* **Context:** *server, location*

Similar to if, but if this directive is not preceded by an if/elif directive, or the result of the leading if/elif directive is true, it will not take effect.

> This directive will create a new location just like if, please refer to [if is evil](https://web.archive.org/web/20231227223503/https://www.nginx.com/resources/wiki/start/topics/depth/ifisevil/)

#### else

* **Syntax:** `else {...}`

* **Default:** —

* **Context:** *server, location*

Similar to if and elif, but does not contain any conditional expressions, it is always true. If this directive is not preceded by an if/elif directive, or the result of the leading if/elif directive is true, it will not take effect.

> This directive will create a new location just like if, please refer to [if is evil](https://web.archive.org/web/20231227223503/https://www.nginx.com/resources/wiki/start/topics/depth/ifisevil/)

#### goto

The original work is from [Angie](https://github.com/webserver-llc/angie/commit/8b6489cbbe03dbcf8b99f996c785099fcfc2d922).

* **Syntax:** `goto @named_location;`

* **Default:** —

* **Context:** *server, if in server, location, if in location*

Performs an unconditional internal redirect to a named location without modifying the `$uri`. Unlike `rewrite`, the directive does not change `$uri`. The redirect consumes one `uri_changes` slot; a cycle is detected and results in a 500 error.

The directive provides a clean alternative to common workarounds used to jump to a named location from the rewrite phase, such as abusing `try_files` with a guaranteed-nonexistent path as a fallback, or triggering `error_page` with an otherwise-unused status code via `return`.

Example:
```nginx
location /one {
    goto @two;
}

location @two {
    return 200 "Hello from @two";
}
```

[Back to TOC](#table-of-contents)

## Access Log

### Conditional and sampled access logging

#### access_log

* **Syntax:** `access_log path [format [buffer=size] [gzip[=level]] [flush=time] [if=condition] [sample=number]];`

* **Syntax:** `access_log off;`

* **Default:** `access_log logs/access.log combined;`

* **Context:** *http, server, location, if in location, limit_except, when*

Refer to [access_log](https://nginx.org/en/docs/http/ngx_http_log_module.html#access_log) for the original directive behavior.

Define conditions with `ngx_expr_module` and place conditional log entries in `when` blocks. Matching entries are processed in configuration order. Use `when !condition_name` for the inverse case.

When both `when` and `if=` are specified, both must permit logging. The `if!=` parameter is not supported. This also applies to `upstream_log`.

An unconditional entry or a matching `when` selects the current level's log list. Otherwise, the nearest parent level with active entries is used. Parent and child lists are not combined. Inherited conditions use the current expression definitions.

The `if=` and `sample=` parameters filter entries in the selected list. A failed filter, a matching `off`, or a write failure does not select a parent list. `upstream_log` and `stat_log` use the same rules independently.

`sample=number` accepts integers from `0` to `2147483647`; the value can contain variables. `0` skips this destination. `1` (the default) logs every eligible request or session. `N > 1` logs each entry with probability `1/N`. Destinations are sampled independently. With `upstream_log`, each upstream attempt is sampled separately.

```nginx
map $host $access_sample {
    default 20;
    important.example.com 1;
}

access_log logs/access.log combined sample=$access_sample;
upstream_log logs/upstream.log upstream sample=20;
```

Sampling is applied after `when` and `if=` and does not require `ngx_expr_module`. Invalid literal values or repeated `sample=` parameters are configuration errors. Invalid variable values log an error and skip only that entry.

```nginx
expr loggable !str_eq $status 204;

when loggable {
    access_log logs/access.log combined;
}
```

A matching `off` stops subsequent `access_log` entries at the selected level. Also available in Stream (`stream`, `server`, `when`), where an explicit log format is required.

[Back to TOC](#table-of-contents)

## ModSecurity

Refer to [ngx_http_modsecurity_module](https://github.com/owasp-modsecurity/ModSecurity-nginx).

This module connects NGINX/OpenResty with libModSecurity v3. This bundle applies a ModSecurity connector patch that adds log variables for ModSecurity interventions and matched rule IDs, skips deleted request/response headers, and adds `modsecurity_bypass`.

### Conditional ModSecurity bypass

#### modsecurity_bypass

* **Syntax:** `modsecurity_bypass string ...;`

* **Default:** —

* **Context:** *http, server, location*

Defines conditions under which the request will not be checked by ModSecurity. If at least one value of the string parameters is not empty and is not equal to `"0"`, then the request bypasses ModSecurity.

[Back to TOC](#table-of-contents)

# Copyright & License

The bundle itself is licensed under the 2-clause BSD license.

NGINX is a registered trademark owned by F5 NETWORKS, INC.
OpenResty® is a registered trademark owned by OpenResty Inc.

The maintainer (Hanada) of this customized bundle is not sponsored by or affiliated with OpenResty Inc. or NGINX Official / F5 NETWORKS, INC.

See LICENSE for details.

[Back to TOC](#table-of-contents)
