#!/bin/sh
# Shared local and CI checks. Run from any working directory.
set -eu
cd "$(dirname "$0")/.."

select_python() {
    for candidate in ${MASQUE_OPS_PYTHON:+"$MASQUE_OPS_PYTHON"} \
        python3 python3.14 python3.13 python3.12 python3.11; do
        if MASQUE_OPS_PYTHON=$("$candidate" -c '
import sys
if sys.version_info < (3, 11):
    sys.exit(1)
print(sys.executable)
' 2>/dev/null); then
            export MASQUE_OPS_PYTHON
            return
        fi
    done
    echo 'Python 3.11 or newer is required. Set MASQUE_OPS_PYTHON to its executable.' >&2
    exit 1
}

quick() {
    cargo fmt --all --check
    cargo fmt --manifest-path verification/inventory/Cargo.toml --check
    cargo fmt --manifest-path verification/rust/Cargo.toml --check
    # Check each file individually with the interpreter named by its shebang.
    for script in install-latest.sh install-ops.sh install-probe.sh \
        .agents/skills/masque-ops/scripts/*.sh \
        deploy/install.sh deploy/masque-maintain scripts/*.sh verification/*.sh tests/*.sh tests/e2e/*.sh; do
        case "$(head -n 1 "$script")" in
            *bash) bash -n "$script" ;;
            *) sh -n "$script" ;;
        esac
    done
}

quality() (
    select_python
    # Installed launchers and command fixtures invoke /usr/bin/env python3.
    python_bin=$(mktemp -d "${TMPDIR:-/tmp}/masque-check-python.XXXXXX")
    trap 'rm -rf -- "$python_bin"' EXIT
    ln -s "$MASQUE_OPS_PYTHON" "$python_bin/python3"
    PATH="$python_bin:$PATH"
    export PATH
    quick
    "$MASQUE_OPS_PYTHON" verification/check_matrix.py
    "$MASQUE_OPS_PYTHON" verification/alignment.py
    cargo clippy --locked --manifest-path verification/inventory/Cargo.toml --all-targets -- -D warnings
    cargo test --locked --manifest-path verification/rust/Cargo.toml --features concurrency
    cargo test --locked --manifest-path verification/inventory/Cargo.toml
    cargo run --locked --quiet --manifest-path verification/inventory/Cargo.toml -- check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    shellcheck install-latest.sh install-ops.sh install-probe.sh \
        .agents/skills/masque-ops/scripts/*.sh \
        deploy/install.sh deploy/masque-maintain scripts/*.sh verification/*.sh tests/*.sh tests/e2e/*.sh
    sh tests/install-ops.sh
    sh tests/install-probe.sh
    sh tests/release-metadata.sh
    "$MASQUE_OPS_PYTHON" -m unittest -v tests/test_masque_ops.py tests/test_performance_baseline.py verification/test_evidence.py
)

msrv() { cargo +1.88.0 check --workspace --locked; }
test_workspace() { cargo test --workspace --locked; }

test_macos_arm64() {
    if [ "$(uname -s)/$(uname -m)" != Darwin/arm64 ]; then
        echo 'scripts/check.sh macos-arm64 requires native Apple Silicon macOS.' >&2
        return 2
    fi
    test_workspace
    result=$(cargo test --locked -p masque-probe --bin masque-probe \
        binds_loopback_for_both_address_families -- --ignored)
    printf '%s\n' "$result"
    printf '%s\n' "$result" | grep -q 'test result: ok. 1 passed; 0 failed'
}

case "${1:-}" in
    quick) quick ;;
    quality) quality ;;
    msrv) msrv ;;
    test) test_workspace ;;
    macos-arm64) test_macos_arm64 ;;
    full) quality; msrv; test_workspace ;;
    *) echo "Usage: scripts/check.sh {quick|quality|msrv|test|macos-arm64|full}" >&2; exit 2 ;;
esac
