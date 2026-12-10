#!/usr/bin/env bash
# Exercise the retirement check with real Git snapshots and bundle archives.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
git init -q checkout
cd checkout
git config user.name test
git config user.email test@example.invalid
git config commit.gpgsign false
nginx=1.31.11
port=patches/openresty-nginx/$nginx
mkdir -p "$port" patches/nginx-compat util "$work/bin"
cp "$repo/util/"{apply-nginx-extensions.py,openresty-version.sh} util/
printf 'ARG RESTY_NGINX_VERSION="%s"\nARG RESTY_MAJOR_VERSION=2\nARG RESTY_RELEASE_VERSION=408\n' "$nginx" > Dockerfile
echo 1.31.9.1 > "$port/base"
export FIXTURES=$work
cat > "$work/bin/docker" <<'SH'
#!/usr/bin/env bash
set -eu
case $1 in
    build) cat "${!#}/source-id" ;;
    run)   cat "$FIXTURES/${7}.tar.gz" ;;
    *) exit 1 ;;
esac
SH
chmod +x "$work/bin/docker"
export PATH="$work/bin:$PATH"
dir=openresty-1.31.11.2.408/bundle/nginx-$nginx
mkdir -p "$work/$dir/"{src,auto}
for side in port official; do
    echo "$side" > source-id
    echo "$side" > "$work/$dir/configure"
    tar czf "$work/$side.tar.gz" -C "$work" "${dir%%/*}"
    python3 - "$side" <<'PY' > "patches/nginx-compat/$nginx.sha256"
import hashlib, sys
content = (sys.argv[1] + '\n').encode()
print(hashlib.sha256(b'configure\0' + hashlib.sha256(content).digest()).hexdigest())
PY
    if [[ $side == official ]]; then rm "$port/base"; fi
    git add -A; git commit -qm "$side"
done
before=$(git rev-parse HEAD^)
bash "$repo/util/ci/compare-nginx-port.sh" "$before" > "$work/diff"
grep -Fxq -- '-port' "$work/diff"
grep -Fxq -- '+official' "$work/diff"
printf 'unreviewed\n' > "patches/nginx-compat/$nginx.sha256"
git commit -qam 'mismatched checksum'
if bash "$repo/util/ci/compare-nginx-port.sh" "$before" > "$work/log" 2>&1; then exit 1; fi
grep -Fq 'unexpected OpenResty-patched nginx source' "$work/log"
