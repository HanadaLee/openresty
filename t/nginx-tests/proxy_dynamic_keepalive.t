#!/usr/bin/perl

# Observe reuse at the actual origin, with the same address behind named groups.

use warnings;
use strict;
use Test::More;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }
use lib 'lib';
use Test::Nginx;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy map rewrite/)->has_daemon('openssl');
plan(skip_all => 'pinned legacy nginx core')
    if $t->has_module('(?:nginx|openresty)/1\.31\.(?:9|10)(?:[.\s]|$)');
my $d = $t->testdir();
$t->write_file('openssl.cnf', "[req]\ndistinguished_name=dn\n[dn]\n");
local $ENV{OPENSSL_CONF} = "$d/openssl.cnf";
system('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=origin.test', '-keyout', "$d/test.key", '-out', "$d/test.crt") == 0 or die;
my $lua = $t->has_module('ngx_lua|lua-nginx-module');
my $groups = !$lua ? '' : <<'END';
upstream lua_peers {
    server 0.0.0.1:1;
    keepalive 0;
    balancer_ssl_session_cache 0;
    balancer_by_lua_block {
        assert(require("ngx.balancer").set_current_peer("127.0.0.1", %%PORT_8090%%))
    }
}
END
my $hooks = '';
if ($lua) {
    for my $hook (qw/certificate verify/) {
        $hooks .= <<"END";
        location /hook_$hook {
            proxy_ssl_${hook}_by_lua_block { return }
            proxy_ssl_name origin.test;
            proxy_ssl_verify on;
            proxy_ssl_trusted_certificate test.crt;
            proxy_pass \$hook_origin;
        }
END
    }
}
my $origin = '';
my $locations = '';
for my $v (2, 3) {
    my $alias = $v == 2 ? 'listen 127.0.0.2:8092 ssl;' : '';
    $origin .= <<"END";
    server {
        listen 127.0.0.1:809$v ssl;
        $alias
        ssl_protocols TLSv1.$v;
        ssl_session_cache shared:origin:1m;
        ssl_certificate test.crt;
        ssl_certificate_key test.key;
        location / { return 200 "peer=\$connection/\$connection_requests/\$ssl_session_reused/\$http_host"; }
        location /sni { return 200 "\$connection/\$ssl_server_name"; }
        location /retry {
            if (\$ssl_server_name = origin.test) { return 503; }
            return 200 "\$server_addr/\$ssl_server_name";
        }
        location /close { keepalive_timeout 0; return 200 "peer=\$connection/\$connection_requests/\$ssl_session_reused/\$http_host"; }
    }
END
    $locations .= <<"END";
    location /tls$v/ {
        proxy_dynamic_keepalive_requests 0;
        proxy_ssl_protocols TLSv1.$v;
        proxy_pass https://127.0.0.1:%%PORT_809$v%%/close\$is_args;
    }
    location /pooled$v/ {
        proxy_ssl_name \$arg_name;
        proxy_ssl_protocols TLSv1.$v;
        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate test.crt;
        proxy_pass https://127.0.0.1:%%PORT_809$v%%/\$is_args;
    }
    location /nosess$v/ {
        proxy_dynamic_keepalive_requests 0;
        proxy_ssl_session_reuse off;
        proxy_pass https://127.0.0.1:%%PORT_809$v%%/close\$is_args;
    }
END
}
$t->write_file_expand('nginx.conf', <<"END");
%%TEST_GLOBALS%%
daemon off;
worker_processes 1;
events { }
http {
    %%TEST_GLOBALS_HTTP%%
    proxy_dynamic_keepalive 2;
    proxy_dynamic_keepalive_requests 20;
    proxy_dynamic_keepalive_time 1h;
    proxy_dynamic_keepalive_timeout 30s;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host \$host;
    proxy_ssl_server_name on;
    proxy_ssl_name \$host;
    upstream registered { server 127.0.0.1:8090; keepalive 0; }
    resolver 127.0.0.1:%%PORT_8980_UDP%% ipv6=off;
    map \$upstream_addr \$peer_sni {
        volatile;
        default missing.test;
        127.0.0.1:%%PORT_8092%% origin.test;
        127.0.0.2:%%PORT_8092%% origin.test;
        "127.0.0.1:%%PORT_8092%%, 127.0.0.2:%%PORT_8092%%" two.test;
        "127.0.0.2:%%PORT_8092%%, 127.0.0.1:%%PORT_8092%%" one.test;
    }
    map \$arg_tls \$hook_origin {
        default http://127.0.0.1:%%PORT_8090%%;
        1 https://127.0.0.1:%%PORT_8092%%;
    }
    $groups
    $origin
    server {
        listen 127.0.0.1:8090;
        listen 127.0.0.1:8091;
        listen 127.0.0.1:8094;
        location / { return 200 "peer=\$connection/\$connection_requests/./\$http_host"; }
    }
    server {
        listen 127.0.0.1:8080;
        location /on { proxy_pass http://127.0.0.1:%%PORT_8090%%/\$is_args; }
        location /dns { proxy_pass http://\$arg_origin:%%PORT_8090%%/; }
        location /also { proxy_pass http://127.0.0.1:%%PORT_8090%%/\$is_args; }
        location /port1 { proxy_pass http://127.0.0.1:%%PORT_8091%%/\$is_args; }
        location /port2 { proxy_pass http://127.0.0.1:%%PORT_8094%%/\$is_args; }
        location /off { proxy_dynamic_keepalive_requests 0; proxy_pass http://127.0.0.1:%%PORT_8090%%/\$is_args; }
        location /group { proxy_pass http://registered; }
        location /var { proxy_pass http://\$arg_group; }
        location /peer-name {
            proxy_ssl_name \$peer_sni;
            proxy_ssl_verify on;
            proxy_ssl_trusted_certificate test.crt;
            proxy_pass https://127.0.0.1:%%PORT_8092%%/sni\$is_args;
        }
        location /retry {
            proxy_ssl_name \$peer_sni;
            proxy_next_upstream http_503;
            add_header X-Attempts \$upstream_status;
            proxy_pass https://\$arg_origin:%%PORT_8092%%/retry;
        }
        $hooks
        $locations
    }
    server {
        listen 127.0.0.1:8080;
        server_name inherited.test;
        proxy_dynamic_keepalive_requests 1;
        location / { proxy_pass http://127.0.0.1:%%PORT_8090%%/\$is_args; }
        location /on {
            proxy_dynamic_keepalive_requests 2;
            proxy_pass http://127.0.0.1:%%PORT_8090%%/\$is_args;
        }
    }
}
END
$t->run_daemon(sub {
    my $sock = IO::Socket::INET->new(LocalAddr => '127.0.0.1',
        LocalPort => port(8980), Proto => 'udp') or die "DNS socket: $!";
    $t->write_file('dns-ready', '1');
    while ($sock->recv(my $query, 512)) {
        my ($id) = unpack 'n', $query;
        for my $name (qw/origin retry/) {
            my $question = pack('C/a* C/a* x n2', $name, 'test', 1, 1);
            next unless substr($query, 12, length $question) eq $question;
            my @ips = $name eq 'retry' ? (1, 2) : (1);
            my $reply = pack('n6', $id, 0x8180, 1, scalar @ips, 0, 0) . $question;
            $reply .= pack('n3 N n C4', 0xc00c, 1, 1, 60, 4, 127, 0, 0, $_) for @ips;
            $sock->send($reply);
        }
    }
});
$t->waitforfile("$d/dns-ready");
$t->plan(57)->run();
for my $case (
    ['proxy_dynamic_keepalive on;', qr/"proxy_dynamic_keepalive" directive invalid number/],
    ['server { proxy_dynamic_keepalive off; }', qr/"proxy_dynamic_keepalive" directive is not allowed here/],
    ['proxy_dynamic_keepalive_requests off;', qr/"proxy_dynamic_keepalive_requests" directive invalid number/],
) {
    $t->write_file_expand('invalid.conf', "%%TEST_GLOBALS%%\nevents {}\nhttp { $case->[0] }\n");
    my $pid = open(my $pipe, '-|');
    die "fork: $!" unless defined $pid;
    if (!$pid) {
        open STDERR, '>&', \*STDOUT or die "dup: $!";
        exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'invalid.conf', '-t', '-e', 'stderr');
        die "exec: $!";
    }
    my $output = do { local $/; <$pipe> };
    close $pipe;
    ok($? != 0 && $output =~ $case->[1], "reject $case->[0]") or diag($output);
}
sub peer {
    my ($url, $host) = @_;
    my $r = http("GET $url HTTP/1.0\r\nHost: $host\r\n\r\n");
    my @v = $r =~ /peer=(\d+)\/(\d+)\/([.r])\/([\w.:-]+)/;
    BAIL_OUT("no origin reply for $url: $r") unless @v == 4;
    return \@v;
}
my $a = peer('/on', 'a.test');
my $b = peer('/also', 'a.test');
is($a->[0], $b->[0], 'compatible locations share the worker pool');
is($b->[1], 2, 'second HTTP request on the original socket');
my $other = peer('/on', 'b.test');
is($other->[0], $a->[0], 'different outgoing Host reuses the same socket');
is_deeply([$a->[3], $other->[3]], ['a.test', 'b.test'], 'origin receives each outgoing Host');
for my $case (['/off', 'a.test', 0], ['/', 'inherited.test', 1]) {
    my ($url, $host, $limit) = @$case;
    my $first = peer($url, $host);
    my $next = peer($url, $host);
    isnt($first->[0], $a->[0], "limit $limit bypasses the idle connection");
    isnt($first->[0], $next->[0], "limit $limit does not cache the new connection");
    is(peer('/on', 'a.test')->[0], $a->[0], "limit $limit leaves the shared idle socket available");
}
my $two = peer('/on', 'inherited.test');
isnt($two->[0], $a->[0], 'lower location limit rejects an already exhausted idle socket');
is($two->[1], 1, 'first request starts a new connection');
my $last = peer('/on', 'inherited.test');
is_deeply([@$last[0, 1]], [$two->[0], 2], 'limit 2 reuses the first connection exactly once');
isnt(peer('/on', 'a.test')->[0], $two->[0], 'the connection is closed after its second request');
my $sni = http_get('/peer-name');
my ($sni_id) = $sni =~ /\r\n\r\n(\d+)\/origin\.test$/;
ok(defined $sni_id, 'verified handshake sends the SNI mapped from the selected address');
like(http_get('/peer-name'), qr/\r\n\r\n\Q$sni_id\E\/origin\.test$/, 'same peer and SNI reuse the connection');
my $retry = http_get('/retry?origin=retry.test');
like($retry, qr/^X-Attempts: 503, 200\r?$/mi, 'first peer requests a retry');
like($retry, qr/\r\n\r\n(?:127\.0\.0\.1\/one\.test|127\.0\.0\.2\/two\.test)$/, 'retry sends the SNI for the second peer');
SKIP: {
    skip 'no Lua upstream TLS handlers', 6 unless $lua;
    for my $hook (qw/certificate verify/) {
        my $plain = peer("/hook_$hook", 'origin.test');
        is(peer("/hook_$hook", 'origin.test')->[0], $plain->[0], "HTTP reuses its connection with the Lua $hook handler configured");
        my $tls = peer("/hook_$hook?tls=1", 'origin.test');
        my $again = peer("/hook_$hook?tls=1", 'origin.test');
        isnt($again->[0], $tls->[0], "HTTPS opens a new connection with the Lua $hook handler");
        is($again->[2], '.', "HTTPS does not resume the session with the Lua $hook handler");
    }
}
my $dns = peer('/dns?origin=origin.test', 'origin.test');
is(peer('/dns?origin=origin.test', 'origin.test')->[0], $dns->[0], 'reuses the resolved DNS peer');
my $resident = peer('/on', 'a.test');
my $port1 = peer('/port1', 'b.test');
my $port2 = peer('/port2', 'b.test');
isnt($port1->[0], $other->[0], 'different peer port opens a new connection');
isnt($port2->[0], $port1->[0], 'third peer port opens a new connection');
isnt(peer('/on', 'a.test')->[0], $resident->[0], 'total capacity enforced across origins');
isnt(peer('/group', 'a.test')->[0], peer('/group', 'a.test')->[0], 'literal upstream group untouched');
isnt(peer('/var?group=registered', 'a.test')->[0], peer('/var?group=registered', 'a.test')->[0], 'variable matching a group untouched');
SKIP: {
    skip 'no Lua balancer in standalone nginx', 1 unless $lua;
    isnt(peer('/var?group=lua_peers', 'a.test')->[0], peer('/var?group=lua_peers', 'a.test')->[0], 'Lua balancer group remains outside dynamic pooling');
}
for my $v (2, 3) {
    my $warm = peer("/pooled$v/?name=origin.test", 'a.test');
    my $again = peer("/pooled$v/?name=origin.test", 'b.test');
    is($warm->[0], $again->[0], "TLS 1.$v verified socket reused across HTTP hosts");
    is($again->[1], 2, "TLS 1.$v second request on the same socket");
    is_deeply([$warm->[3], $again->[3]], ['a.test', 'b.test'], "TLS 1.$v origin receives both HTTP hosts");
    like(http("GET /pooled$v/?name=mismatch.test HTTP/1.0\r\nHost: b.test\r\n\r\n"), qr/^HTTP\/\S+ 502 /, "TLS 1.$v wrong certificate name rejected");
    my $first = peer("/tls$v/", 'one.test');
    my $next = peer("/tls$v/", 'one.test');
    isnt($first->[0], $next->[0], "TLS 1.$v uses new TCP connections");
    is($first->[2], '.', "TLS 1.$v cold");
    is($next->[2], 'r', "TLS 1.$v resumes with connection reuse disabled locally");
    is(peer("/tls$v/", 'two.test')->[2], '.', "TLS 1.$v SNI isolation");
    is(peer("/nosess$v/", 'one.test')->[2], '.', "TLS 1.$v reuse disabled, first");
    is(peer("/nosess$v/", 'one.test')->[2], '.', "TLS 1.$v reuse disabled, second");
}

my $conf = $t->read_file('nginx.conf');
$conf =~ s/proxy_dynamic_keepalive 2;/proxy_dynamic_keepalive 0;/ or die 'missing pool size';
$t->stop();
$t->write_file('nginx.conf', $conf);
$t->run();
isnt(peer('/on', 'a.test')->[0], peer('/on', 'a.test')->[0], 'zero pool size disables socket reuse');
for my $v (2, 3) {
    my $first = peer("/tls$v/", 'one.test');
    my $next = peer("/tls$v/", 'one.test');
    is_deeply([$first->[2], $next->[2]], ['.', '.'], "zero pool size disables TLS 1.$v session resumption");
}
