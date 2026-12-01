#!/usr/bin/env bash
# Provision the pinned Linux release tools on an ephemeral Ubuntu CI runner.
set -euo pipefail
cd "$(dirname "$0")"
: "${RUNNER_TEMP:?}" "${GITHUB_PATH:?}"
dest=$(mktemp -d "$RUNNER_TEMP/masque-verifiers.XXXXXXXX")
install_release() {
    local repo=$1 tag=$2 name=$3 executable=$4 check binary
    check=$(awk -v name="$name" '$2 == name { print }' SHA256SUMS)
    [[ -n "$check" ]]
    (
        cd "$dest"
        curl --fail --silent --show-error --location --retry 3 \
            "https://github.com/$repo/releases/download/$tag/$name" --output "$name"
        sha256sum --check --status <<< "$check"
        mkdir "$executable"
        case "$name" in
            *.zip) unzip -q "$name" -d "$executable" ;;
            *.tar.gz) tar -xzf "$name" -C "$executable" ;;
        esac
        binary=$(find "$executable" -type f -name "$executable" -perm /111 -print -quit)
        [[ -n "$binary" ]]
        dirname "$dest/$binary" >> "$GITHUB_PATH"
    )
}

case "${1:-}" in
    z3) install_release Z3Prover/z3 z3-5.4.1 z3-5.4.1-x64-glibc-2.39.zip z3 ;;
    kani)
        # The release bundle contains CBMC along with the matching Kani driver.
        (
            cd "$dest"
            crate=kani-verifier-0.68.0.crate
            bundle=kani-0.68.0-x86_64-unknown-linux-gnu.tar.gz
            curl -fsSL --retry 3 "https://static.crates.io/crates/kani-verifier/$crate" -o "$crate"
            curl -fsSL --retry 3 "https://github.com/model-checking/kani/releases/download/kani-0.68.0/$bundle" -o "$bundle"
            for file in "$crate" "$bundle"; do
                check=$(awk -v file="$file" '$2 == file {print}' "$OLDPWD/SHA256SUMS")
                sha256sum --check --status <<< "$check"
            done
            tar xzf "$crate"
            cargo install --locked --path kani-verifier-0.68.0
            cargo kani setup --use-local-bundle "$dest/$bundle"
        )
        if [[ ${2:-} == wire ]]; then
            cargo fetch --locked --manifest-path ../Cargo.toml
        elif [[ ${2:-} == core ]]; then
            cargo fetch --locked --manifest-path rust/Cargo.toml
        else
            echo "usage: bash verification/ci-tools.sh kani {wire|core}" >&2
            exit 2
        fi
        ;;
    models)
        install_release leanprover/lean4 v4.36.0 lean-4.36.0-linux.zip lean
        install_release maude-lang/Maude Maude3.5.1 Maude-3.5.1-linux-x86_64.zip maude
        install_release tamarin-prover/tamarin-prover 1.12.0 tamarin-prover-1.12.0-linux64-ubuntu.tar.gz tamarin-prover
        cargo fetch --locked --manifest-path ../Cargo.toml
        cargo fetch --locked --manifest-path rust/Cargo.toml
        ;;
    *) echo "usage: bash verification/ci-tools.sh {z3|models|kani}" >&2; exit 2 ;;
esac
