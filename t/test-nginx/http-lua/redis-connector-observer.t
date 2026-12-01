use Test::Nginx::Socket::Lua 'no_plan';

repeat_each(1);
our $path = "/tmp/redis-observer-$$.sock";
run_tests();

__DATA__

=== TEST 1: failed authentication exposes the socket to the observer and preserves the Redis error
--- main_config eval
"stream { server { listen unix:$::path; content_by_lua_block { " . q{
    local sock = assert(ngx.req.socket())
    local request = '*2\r\n$4\r\nauth\r\n$3\r\nbad\r\n'
    assert(sock:receive(#request) == request)
    assert(sock:send('-ERR denied\r\n'))
} . '} } }'
--- config eval
"location = /test { content_by_lua_block { local path = 'unix:$::path'\n" . q{
    local connector = require 'resty.redis.connector'
    local host = { path = path, password = 'bad' }
    local sock
    local rc = assert(connector.new({}, function(client)
        assert(not sock)
        sock = client._sock
        local sent, received = sock:getbytes()
        assert(sent == 0 and received == 0)
    end))
    local result, err = rc:connect_to_host(host)
    assert(not result and err == 'ERR denied', err)
    local sent, received = sock:getbytes()
    assert(sent == 23 and received == 13)
    local plain = assert(connector.new({}))
    result, err = plain:connect_to_host(host)
    assert(not result and err == 'ERR denied', err)
    ngx.say('ok')
} . '} }'
--- request
GET /test
--- response_body
ok
--- no_error_log
lua entry thread aborted
