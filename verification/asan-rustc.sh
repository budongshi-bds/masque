#!/usr/bin/env bash
# Optional arm64 Linux build-std workaround: the low-level compiler runtime
# must initialize without calling an ASan-instrumented intrinsic recursively.
set -euo pipefail
compiler=$1
shift
original=("$@")
args=()
crate=''
target=''
while (($#)); do
    case "$1" in
        --crate-name) crate=$2; args+=("$1" "$2"); shift 2 ;;
        --target) target=$2; args+=("$1" "$2"); shift 2 ;;
        -Zsanitizer=address) shift ;;
        *) args+=("$1"); shift ;;
    esac
done
if [[ "$crate" == compiler_builtins && "$target" == aarch64-unknown-linux-gnu ]]; then
    exec "$compiler" "${args[@]}"
fi
exec "$compiler" "${original[@]}"
