# OpenResty nginx patch ports

The build uses `patches/nginx/<nginx-version>/` from the pinned OpenResty commit when available. A local directory for the same version is an error. If neither series exists, the build stops.

A local port lives in `patches/openresty-nginx/<nginx-version>/`. Its `base` file contains the OpenResty version the patches come from, for example `1.31.9.1`. The first three components name the upstream patch directory; the last component is the vendor header revision. Store only the `nginx-<nginx-version>-<name>.patch` files that replace inherited patches. Inherited patch contents stay intact, including the directory prefix discarded by `patch -p1`.

The pinned `util/mirror-tarballs` controls the order and conditions of application. A port can include `mirror-tarballs.patch` against that file to omit a change already present in nginx; explain the omission at the call site. While patching the ported nginx source, line offsets are allowed and context fuzz is disabled. The resulting `configure`, `auto/` and `src/` inputs are verified against `patches/nginx-compat/<nginx-version>.sha256` before nginx-ext is applied.

`bash util/ci/compare-nginx-port.sh <previous-commit>` compares the two bundle sources when the previous commit contains a local port for the configured nginx version and the current checkout uses the official series. CI prints the source diff and verifies both source checksums; the regular build and module regressions run on the candidate.
