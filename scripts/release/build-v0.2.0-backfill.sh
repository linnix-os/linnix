#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || $(uname -m) != x86_64 ]]; then
    echo "Usage on x86_64 Linux: $0 <clean v0.2.0 worktree> <new output directory>" >&2
    exit 2
fi

patch=$(realpath "$(dirname "$0")/v0.2.0-packaging.patch")
output=$(realpath -m "$2")
cd "$1"
if [[ $(git rev-parse HEAD) != 84ce58a0f32032cb01f6e27f648bd7f0c8f481bd ||
      -n $(git status --porcelain) ]]; then
    echo "Expected a clean worktree at the v0.2.0 source commit" >&2
    exit 2
fi

mkdir "$output"
git apply "$patch"
lock_checksum=$(sha256sum -- Cargo.lock)

target=x86_64-unknown-linux-gnu
native_target=$(realpath -m "${CARGO_TARGET_DIR:-target}")
native_release="$native_target/$target/release"
bpf_release=target/bpfel-unknown-none/release

CARGO_TARGET_DIR="$native_target" cargo build --locked --release --target "$target" -p cognitod -p linnix-cli
# The tagged xtask selects nightly-2024-12-10 for the eBPF compiler.
CARGO_TARGET_DIR="$PWD/target" cargo xtask build-ebpf --release
sha256sum --check <<< "$lock_checksum"

bundle="linnix-$target"
bundle_dir=$(mktemp -d)
trap 'rm -rf -- "$bundle_dir"' EXIT
mkdir "$bundle_dir/$bundle"
install -m 755 "$native_release/cognitod" "$native_release/linnix-cli" "$bundle_dir/$bundle/"
install -m 644 "$bpf_release/linnix-ai-ebpf-ebpf" "$bpf_release/rss_trace" "$bundle_dir/$bundle/"
tar -C "$bundle_dir" -czf "$output/$bundle.tar.gz" "$bundle"

install -m 644 "$bpf_release/linnix-ai-ebpf-ebpf" "$bpf_release/rss_trace" "$native_release/"
CARGO_TARGET_DIR="$native_target" cargo deb --target "$target" -p cognitod --no-build \
    --output "$output/cognitod_0.2.0_amd64.deb"
CARGO_TARGET_DIR="$native_target" cargo generate-rpm --target "$target" -p cognitod \
    --output "$output/cognitod-0.2.0.x86_64.rpm"

sha256sum --check <<< "$lock_checksum"

cd "$output"
ln cognitod_0.2.0_amd64.deb cognitod_amd64.deb
ln cognitod-0.2.0.x86_64.rpm cognitod.x86_64.rpm
sha256sum -- *.tar.gz *.deb *.rpm > SHA256SUMS
sha256sum --check SHA256SUMS
