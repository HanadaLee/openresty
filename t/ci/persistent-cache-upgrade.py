#!/usr/bin/env python3
"""Upgrade nonempty production snapshots with both prior addresses unavailable."""

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import uuid
from pathlib import Path


def run(*args, **kw):
    return subprocess.run(args, text=True, check=True, **kw)


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


ap = argparse.ArgumentParser()
ap.add_argument("previous")
ap.add_argument("candidate")
ap.add_argument(
    "--keep-dir",
    action="store_true",
    help="Keep the temporary snapshot directory even after a passing run",
)
args = ap.parse_args()
keep_env = os.environ.get("PERSISTENT_CACHE_KEEP_DIR", "").strip().lower()
keep_dir = args.keep_dir or (keep_env not in ("", "0", "false", "no"))
# A binary path can be supplied for the standalone native regression fixture.
root = Path(tempfile.mkdtemp(prefix="shm-upgrade-"))
root.chmod(0o755)
for sub in ("cache", "store", "logs"):
    (root / sub).mkdir(mode=0o777)
    (root / sub).chmod(0o777)
http = port()
origin = port()
while origin == http:
    origin = port()
print("snapshot test directory:", root, flush=True)
conf = f"""user nobody nogroup;
daemon off;
master_process on;
worker_processes 1;
pid {root}/master.pid;
error_log stderr notice;
events {{ worker_connections 128; }}
http {{
 access_log off;
 cache_purge_index_store {root}/store;
 cache_purge_state_zone zone=purge:1m state={root}/purge.zone;
 proxy_cache_path {root}/cache levels=1:2 keys_zone=proxycache:100m use_temp_path=off keys_state={root}/cache.zone;
 cache_key_host example.test;
 cache_key_uri $uri;
 server {{ listen 127.0.0.1:{origin}; location / {{ return 200 v1; }} }}
 server {{ listen 127.0.0.1:{http};
  location /management/ {{ cache_purge_api; }}
  location = /control {{ cache_key_uri $http_x_target_uri; proxy_cache_purge on; }}
  location / {{ proxy_cache_purge on; proxy_cache proxycache;
   proxy_cache_key $uri; proxy_cache_valid 200 1h; proxy_cache_use_stale error http_500;
   add_header X-Cache $upstream_cache_status always; proxy_pass http://127.0.0.1:{origin}; }}
 }}
}}
"""
(root / "nginx.conf").write_text(conf)
run(
    "cc",
    "-Wall",
    "-Werror",
    "-shared",
    "-fPIC",
    "-o",
    str(root / "reserve.so"),
    str(Path(__file__).with_name("ngx_test_reserve_snapshot.c")),
)
name = "shm-upgrade-" + uuid.uuid4().hex[:12]
proc = None
image = None
log = None


def req(path, method="GET", headers=None):
    from http.client import HTTPConnection

    con = HTTPConnection("127.0.0.1", http, timeout=4)
    try:
        con.request(method, path, headers=headers or {})
        res = con.getresponse()
        return res.status, res.read().decode(), res.getheader("X-Cache")
    finally:
        con.close()


def wait(check, timeout=30):
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        try:
            last = check()
            if last:
                return
        except (ConnectionError, OSError) as exc:
            last = exc
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"master exited {proc.returncode}; see {root}")
        time.sleep(0.1)
    raise AssertionError(f"timed out: {last}; see {root}")


def start(which, reserve):
    global proc, image, log
    image = which
    env = (
        {"LD_PRELOAD": str(root / "reserve.so"), "SNAPSHOT_TEST_DIR": str(root)}
        if reserve
        else {}
    )
    binary = "/usr/local/openresty/sbin/nginx"
    if which.startswith("/"):
        cmd = [which]
    else:
        cmd = [
            "docker",
            "run",
            "--name",
            name,
            "--network",
            "host",
            "-v",
            f"{root}:{root}",
            "--entrypoint",
            binary,
        ]
        for k, v in env.items():
            cmd += ["-e", f"{k}={v}"]
        cmd += [which]
    log = (root / "startup.log").open("wb")
    proc = subprocess.Popen(
        cmd + ["-p", str(root) + "/", "-c", str(root / "nginx.conf")],
        stdout=log,
        stderr=log,
        env=dict(os.environ, **env) if which.startswith("/") else None,
    )
    wait(lambda: '"ready":true' in req("/management/capabilities")[1].replace(" ", ""))
    if reserve:
        assert (root / "startup.log").read_text().count("old address unavailable:") == 2
        assert not any((root / f).exists() for f in ("cache.zone", "purge.zone"))
        assert not any(
            (root / f).exists() for f in ("cache.zone.old", "purge.zone.old")
        )


def send(sig):
    if image.startswith("/"):
        proc.send_signal(sig)
    else:
        run(
            "docker",
            "kill",
            "--signal",
            sig.name.removeprefix("SIG"),
            name,
            stdout=subprocess.DEVNULL,
        )


def stop():
    global proc
    send(signal.SIGQUIT)
    assert proc.wait(25) == 0
    log.close()
    proc = None
    if not image.startswith("/"):
        run("docker", "rm", name, stdout=subprocess.DEVNULL)
    assert all((root / f).stat().st_size > 0 for f in ("cache.zone", "purge.zone"))


def unchanged():
    assert req("/warm") == (200, "v1", "HIT")
    invalid = req("/invalid")
    assert invalid[0:2] == (500, "origin-failed"), invalid
    status, body, _ = req("/management/operations/upgrade-1")
    assert status == 200 and json.loads(body)["cleanup"]["state"] == "done", (
        status,
        body,
    )


def cleanup_root():
    try:
        shutil.rmtree(root)
        return
    except PermissionError:
        pass
    cleanup_image = next(
        (img for img in (args.candidate, args.previous) if not img.startswith("/")),
        None,
    )
    if cleanup_image is not None:
        subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{root}:{root}",
                "--entrypoint",
                "/bin/sh",
                cleanup_image,
                "-c",
                'rm -rf -- "$1"/* "$1"/.[!.]* "$1"/..?*',
                "--",
                str(root),
            ],
            capture_output=True,
            check=False,
        )
    shutil.rmtree(root)


passed = False
try:
    start(args.previous, False)
    for path in ("/warm", "/invalid"):
        assert req(path) == (200, "v1", "MISS")
        assert req(path) == (200, "v1", "HIT")
    time.sleep(1.1)  # purge timestamps are compared against second-granularity fills
    s, b, _ = req(
        "/control",
        "PURGE",
        {
            "X-Target-Uri": "/invalid",
            "X-Cache-Purge-Type": "url",
            "X-Cache-Purge-Action": "invalidate",
            "X-Cache-Purge-Operation-Id": "upgrade-1",
            "X-Cache-Purge-Issued-At": str(int(time.time() * 1000)),
        },
    )
    assert s == 202, (s, b)
    wait(
        lambda: (
            json.loads(req("/management/operations/upgrade-1")[1])["cleanup"]["state"]
            == "done"
        )
    )
    status, body, _ = req("/management/operations/upgrade-1")
    assert status == 200 and json.loads(body)["cleanup"]["affected"] == 1, body
    stop()
    (root / "nginx.conf").write_text(
        conf.replace("return 200 v1;", "return 500 origin-failed;")
    )
    for iteration in range(2):
        start(args.candidate, True)
        unchanged()
        # Wait for a new config generation to actually serve a request after HUP.
        token = "reload-" + str(iteration)
        path = root / "nginx.conf"
        path.write_text(
            path.read_text().replace(
                "access_log off;",
                f"add_header X-Generation {token};\n access_log off;",
                1,
            )
            if iteration == 0
            else path.read_text().replace(
                "X-Generation reload-0", "X-Generation reload-1"
            )
        )
        send(signal.SIGHUP)

        def generation(expected=token):
            from http.client import HTTPConnection

            c = HTTPConnection("127.0.0.1", http, timeout=4)
            try:
                c.request("GET", "/management/capabilities")
                res = c.getresponse()
                res.read()
                return res.getheader("X-Generation") == expected
            finally:
                c.close()

        wait(generation)
        unchanged()
        stop()
    passed = True
    print(
        "PASS: old nonempty production snapshots, forced collisions, two cold starts, reload, warm HIT, strict INVALIDATE and durable PURGE status",
        flush=True,
    )
finally:
    if proc is not None:
        if image.startswith("/"):
            if proc.poll() is None:
                proc.terminate()
        else:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
        if log:
            log.close()
        if (root / "startup.log").exists():
            print((root / "startup.log").read_text()[-2500:])
    if passed and not keep_dir:
        cleanup_root()
    else:
        print("snapshot test directory kept:", root, flush=True)
