use Test::Nginx::Socket::Lua 'no_plan';

repeat_each(1);
our $back = "/tmp/cosock-bytes-back-$$.sock";
our $runner = "/tmp/cosock-bytes-run-$$.sock";
our $exercise = <<'LUA';
    local s = ngx.socket.tcp()
    local function counts(socket, sent, received)
        local a, b = socket:getbytes()
        assert(a == sent and b == received, a .. '/' .. b)
    end
    counts(s, 0, 0)
    assert(s:connect('unix:BACK'))
    assert(s:send('echo\n'))
    assert(s:receive('*l') == 'one')
    assert(s:receiveuntil('\r\n')() == 'two')
    counts(s, 5, 10)
    assert(s:setkeepalive())
    counts(s, 5, 10)
    local t = ngx.socket.tcp()
    assert(t:connect('unix:BACK'))
    assert(t:getreusedtimes() == 1)
    counts(t, 0, 0)
    assert(t:send('partial\n'))
    local line, err, partial = t:receive('*l')
    assert(not line and err == 'closed' and partial == 'oops')
    counts(t, 8, 4)
    t:close()
    counts(t, 8, 4)
    counts(s, 5, 10)
    assert(t:connect('unix:BACK'))
    counts(t, 0, 0)
    assert(t:send('stall\n'))
    t:settimeout(25)
    local n = t:send(string.rep('a', 8 * 1024 * 1024))
    assert(not n)
    local sent, received = t:getbytes()
    assert(sent > 6 and sent < 6 + 8 * 1024 * 1024 and received == 0, sent)
    t:close()
    counts(t, sent, 0)
    ngx.say('ok')
LUA
$exercise =~ s/BACK/$back/g;
my $backend = <<'LUA';
    local s = assert(ngx.req.socket())
    local line = s:receive('*l')
    if line == 'stall' then ngx.sleep(0.2); return end
    assert(line == 'echo'); assert(s:send('one\r\ntwo\r\n'))
    assert(s:receive('*l') == 'partial'); assert(s:send('oops'))
LUA
our $stream = qq{stream {
    server { listen unix:$runner; content_by_lua_block { $exercise } }
    server { listen unix:$back; content_by_lua_block { $backend } }
}};
run_tests();

__DATA__

=== TEST 1: HTTP and Stream sockets count protocol bytes per checkout, including partial transfers
--- main_config eval: $::stream
--- config eval
"location = /http { content_by_lua_block { $::exercise } }" .
"location = /stream { content_by_lua_block { local s = ngx.socket.tcp(); assert(s:connect('unix:$::runner')); ngx.say(assert(s:receive('*l'))); s:close() } }"
--- request eval: ['GET /http', 'GET /stream']
--- response_body eval: ["ok\n", "ok\n"]
--- no_error_log
lua entry thread aborted
