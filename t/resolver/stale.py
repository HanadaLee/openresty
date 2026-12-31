# Copyright (C) Hanada

import http.client
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from common import check_logs

binary = Path(os.environ["TEST_NGINX_BINARY"]).resolve()
root = Path(tempfile.gettempdir())
directory = Path(tempfile.mkdtemp(prefix="resolver-stale-", dir=root))
(directory / "logs").mkdir()
counts = Counter()
refresh_ready = threading.Event()
refresh_release = threading.Event()
address_ready = threading.Event()
srv_replied = threading.Event()
pending = {}
dual = {
    "v4-first.example": (1, 2),
    "v6-first.example": (28, 2),
    "v4-first-nx.example": (1, 3),
    "v6-first-nx.example": (28, 3),
}
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 0))
dns_port = sock.getsockname()[1]
lock = threading.Lock()


def answer(data, peer, end, code, kind=1, value=b"", ttl=30):
    header = struct.pack("!HHHHH", 0x8180 | code, 1, bool(value), 0, 0)
    record = b""
    if value:
        record = struct.pack("!HHHIH", 0xC00C, kind, 1, ttl, len(value)) + value
    sock.sendto(data[:2] + header + data[12:end] + record, peer)


def reply(data, peer):
    p, labels = 12, []
    while data[p]:
        size = data[p]
        labels.append(data[p + 1 : p + size + 1].decode())
        p += size + 1
    p += 1
    name = ".".join(labels)
    qtype = int.from_bytes(data[p:p + 2], "big")
    if name in dual:
        with lock:
            pair = pending.setdefault(name, {})
            pair[qtype] = (data, peer, p + 4)
            if len(pair) != 2:
                return
            del pending[name]
            counts[name] += 1
            first, error = dual[name]
            fresh = counts[name] > 1
        for kind in (first, 29 - first):
            if kind == 1:
                ip = "127.0.0.2" if fresh else "127.0.0.1"
                answer(*pair[kind], 0, value=socket.inet_aton(ip), ttl=30 if fresh else 1)
            else:
                answer(*pair[kind], error if fresh else 0)
        return
    if qtype == 33:
        if address_ready.wait(5):
            sock.sendto(data[:2] + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0)
                        + data[12:p + 4], peer)
            srv_replied.set()
        return
    with lock:
        counts[name] += 1
        count = counts[name]
    if name in ("missing.example", "target.example"):
        if name == "missing.example":
            answer(data, peer, p + 4, 3)
        else:
            answer(data, peer, p + 4, 0, value=socket.inet_aton("127.0.0.2"))
        return
    if name in ("alias.example", "expire.example") and count > 1:
        target = b"\x07missing" if name == "expire.example" or count == 2 else b"\x06target"
        answer(data, peer, p + 4, 0, 5, target + b"\x07example\0")
        return
    code = 0
    empty = False
    if count > 1:
        if name.startswith("drop."):
            return
        if name.startswith("error."):
            code = 2
        elif name.startswith("negative.") or (name == "recover.example" and count == 2):
            code = 3
        elif name.startswith("empty."):
            empty = True
        elif name == "_web._tcp.cross.example":
            code = 3
        else:
            if name == "refresh.example":
                refresh_ready.set()
                refresh_release.wait(3)
            else:
                time.sleep(0.4)
    addr = "127.0.0.1" if count == 1 else "127.0.0.2"
    ttl = 1 if count == 1 else 30
    value = b"" if code or empty else socket.inet_aton(addr)
    answer(data, peer, p + 4, code, value=value, ttl=ttl)


def server():
    while True:
        data, peer = sock.recvfrom(65535)
        threading.Thread(target=reply, args=(data, peer), daemon=True).start()


threading.Thread(target=server, daemon=True).start()
with socket.socket() as temp:
    temp.bind(("127.0.0.1", 0))
    port = temp.getsockname()[1]
conf = f"""daemon off; master_process off; error_log {directory}/error.log debug; pid {directory}/nginx.pid;
events {{}}
http {{ access_log off;
resolver 127.0.0.1:{dns_port} ipv6=off negative_valid=10s stale_valid=10s;
upstream cross {{ zone cross 64k; server cross.example service=_web._tcp resolve; }}
server {{ listen {port}; resolver_timeout 700ms;
location = /origin {{ return 200 $server_addr; }}
location /cross {{ proxy_pass http://$arg_name:{port}/origin; }}
location /stale {{ resolver 127.0.0.1:{dns_port} ipv6=off stale_valid=3s; proxy_pass http://$arg_name:{port}/origin; }}
location /cached {{ resolver 127.0.0.1:{dns_port} ipv6=off negative_valid=10s error_valid=1s stale_valid=3s; proxy_pass http://$arg_name:{port}/origin; }}
location /recover {{ resolver 127.0.0.1:{dns_port} ipv6=off negative_valid=10s error_valid=1s stale_valid=15s; proxy_pass http://$arg_name:{port}/origin; }}
location /dual {{ resolver 127.0.0.1:{dns_port} stale_valid=15s; proxy_pass http://$arg_name:{port}/origin; }}
location /long {{ resolver 127.0.0.1:{dns_port} ipv6=off stale_valid=60s; proxy_pass http://$arg_name:{port}/origin; }}
}} }}"""
(directory / "nginx.conf").write_text(conf)
log = (directory / "stderr.log").open("w")
proc = subprocess.Popen(
    [str(binary), "-p", str(directory), "-c", str(directory / "nginx.conf")], stderr=log
)


def get(path, status=200, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        conn.request("GET", path)
        res = conn.getresponse()
        actual = res.read()
        assert res.status == status, (path, res.status, status, directory)
        if body is not None:
            assert actual == body, (path, actual, body, directory)
        return actual
    finally:
        conn.close()


results = []
try:
    for _ in range(100):
        try:
            get("/origin")
            break
        except OSError:
            if proc.poll() is not None:
                raise RuntimeError((directory / "stderr.log").read_text())
            time.sleep(0.02)
    get("/long?name=drop.idle.example", body=b"127.0.0.1")
    idle_started = time.monotonic()
    cross = "/cross?name=_web._tcp.cross.example"
    get(cross, body=b"127.0.0.1")
    address_ready.set()
    assert srv_replied.wait(3), directory
    negatives = (
        "/stale?name=negative.plain", "/stale?name=empty.plain",
        "/cached?name=negative.example", "/cached?name=empty.example",
    )
    for path in (*negatives, "/recover?name=recover.example"):
        get(path, body=b"127.0.0.1")
    for name in ("refresh", "error", "drop"):
        get("/stale?name=" + name + ".example", body=b"127.0.0.1")
    alias = "/recover?name=alias.example"
    expire = "/cached?name=expire.example"
    dual_paths = ["/dual?name=" + name for name in dual]
    for path in (alias, expire, *dual_paths):
        get(path, body=b"127.0.0.1")
    initial = time.monotonic()
    time.sleep(2.1)
    get(cross, body=b"127.0.0.1")
    results.append("PASS same-name SRV NXDOMAIN does not mask a stale address")
    with ThreadPoolExecutor(6) as pool:
        list(
            pool.map(
                lambda _: get("/stale?name=refresh.example", body=b"127.0.0.1"),
                range(6),
            )
        )
    assert refresh_ready.wait(1), directory
    assert counts["refresh.example"] == 2, (dict(counts), directory)
    refresh_release.set()
    time.sleep(0.2)
    get("/stale?name=refresh.example", body=b"127.0.0.2")
    results.append(
        "PASS stale returns immediately; refresh is single-flight and installs new value"
    )
    get("/stale?name=error.example", body=b"127.0.0.1")
    time.sleep(0.05)
    get("/stale?name=error.example", body=b"127.0.0.1")
    assert counts["error.example"] == 2, (dict(counts), directory)
    results.append("PASS failed refresh retains original positive value")
    for path in (*negatives, "/recover?name=recover.example"):
        get(path, body=b"127.0.0.1")
    time.sleep(0.05)
    for path in (*negatives, "/recover?name=recover.example"):
        assert counts[path.split("=")[1]] >= 2, (dict(counts), directory)
        get(path, body=b"127.0.0.1")
    results.append("PASS NXDOMAIN and NODATA retain stale answers with or without negative caching")
    for path in (alias, expire, *dual_paths):
        get(path, body=b"127.0.0.1")
    for _ in range(100):
        if counts["missing.example"] >= 2 and all(
            get(path) == b"127.0.0.2" for path in dual_paths
        ):
            break
        time.sleep(0.01)
    else:
        raise AssertionError((dict(counts), directory))
    get(alias, body=b"127.0.0.1")
    get(expire, body=b"127.0.0.1")
    results.append("PASS a usable A record wins in either order against AAAA errors")
    results.append("PASS CNAME target failure retains the previous address")
    get("/stale?name=drop.example", body=b"127.0.0.1")
    time.sleep(max(0, 5.2 - (time.monotonic() - initial)))
    get("/stale?name=drop.example", 502)
    for path in (*negatives, expire):
        get(path, 502)
    for _ in range(100):
        if get(alias) == b"127.0.0.2":
            break
        time.sleep(0.02)
    else:
        raise AssertionError((dict(counts), directory))
    results.append("PASS refreshed CNAME replaces stale data only after target success")
    results.append("PASS stale lifetime is not renewed by cache hits or failed refresh")
    get("/recover?name=recover.example", body=b"127.0.0.1")
    for _ in range(100):
        if get("/recover?name=recover.example") == b"127.0.0.2":
            break
        time.sleep(0.02)
    else:
        raise AssertionError((dict(counts), directory))
    results.append("PASS successful refresh replaces stale data after NXDOMAIN")
    time.sleep(max(0, 32 - (time.monotonic() - idle_started)))
    get("/long?name=fresh.trigger.example", body=b"127.0.0.1")
    get("/long?name=drop.idle.example", body=b"127.0.0.1")
    results.append(
        "PASS stale cache survives the native 30-second idle eviction deadline"
    )

finally:
    proc.terminate()
    proc.wait(timeout=5)
    log.close()
    check_logs(directory)
    assert proc.returncode == 0, (
        proc.returncode,
        (directory / "stderr.log").read_text(),
        directory,
    )
    (directory / "results.log").write_text(
        "\n".join(results) + "\n" + repr(dict(counts)) + "\n" + str(directory)
    )
print("\n".join(results))
