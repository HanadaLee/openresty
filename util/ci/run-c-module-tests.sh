#!/usr/bin/env bash

set -euo pipefail

test_image="${1:?Usage: run-c-module-tests.sh <builder-image>}"
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository_root="$(cd "$script_dir/../.." && pwd)"
source "$script_dir/test-run.sh"
init_test_run c-modules
cp -a "$repository_root/t" "$test_snapshot/tests"
cp -a "$script_dir" "$test_snapshot/ci"
record_test_inputs

run_test_phase c-regressions docker run --rm --network none \
    --volume "$test_snapshot:/input:ro" \
    --volume "$test_output:/results" \
    "$test_image" \
    bash -c '
        set -euo pipefail
        (cd /input && sha256sum -c /results/inputs.sha256) > /results/input-verification.log

        bash /input/ci/test-module-abi.sh "$NGINX_SOURCE" /input/tests/module-abi
        bash /input/ci/test-complex-value.sh "$NGINX_SOURCE" /input/tests/complex-value
        python3 /input/tests/module-order/compression.py "$NGINX_SOURCE/objs/ngx_modules.c"
    '
