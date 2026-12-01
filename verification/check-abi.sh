#!/usr/bin/env bash
# Execute both C probes natively on the matching 64-bit Linux architecture.
set -euo pipefail
cd "$(dirname "$0")/.."
arch=${ABI_ARCH:-$(uname -m)}
case "$arch" in x86_64|aarch64) ;; *) exit 2 ;; esac
case "${1:-}" in
    gnu) cc=${ABI_CC:-gcc} ;;
    musl) cc=${ABI_CC:-musl-gcc} ;;
    *) exit 2 ;;
esac
target="$arch-unknown-linux-$1"
if [[ "$arch" != "$(uname -m)" && -z ${ABI_KERNEL_BTF:-} ]]; then
    echo "Cross-architecture assertions require the target kernel BTF in ABI_KERNEL_BTF." >&2
    exit 2
fi
run_probe() {
    if [[ -n ${ABI_RUNNER:-} ]]; then "$ABI_RUNNER" "$1"; else "$1"; fi
}
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
{
    echo 'use std::mem::{align_of, offset_of, size_of};'
    "$cc" -std=c11 -Wall -Werror verification/abi/layout.c -o "$tmp/libc"
    run_probe "$tmp/libc"
    "${ABI_KERNEL_CC:-gcc}" -std=c11 -Wall -Werror -DKERNEL_UAPI verification/abi/layout.c -o "$tmp/uapi"
    run_probe "$tmp/uapi"
    # Kernel socket message layouts are not exported by linux-libc-dev.
    # Use the native runner's kernel, independently of the libc compiler.
    "${BPFTOOL:-bpftool}" -j btf dump file "${ABI_KERNEL_BTF:-/sys/kernel/btf/vmlinux}" format raw |
        python3 verification/abi/kernel_messages.py
    echo 'fn main() {}'
} > "$tmp/assert.rs"
# Build the same locked libc version the release uses. A dedicated target
# directory leaves just one matching rlib for rustc.
cargo build --locked --target-dir "$tmp/target" --target "$target" -p libc
rlibs=("$tmp/target/$target/debug/deps"/liblibc-*.rlib)
[[ ${#rlibs[@]} == 1 ]]
rustc --edition=2024 --target "$target" --emit=metadata -o "$tmp/layout.rmeta" \
    --extern "libc=${rlibs[0]}" "$tmp/assert.rs"
if [[ -n ${ABI_ASSERTIONS:-} ]]; then
    cp "$tmp/assert.rs" "$ABI_ASSERTIONS"
fi
