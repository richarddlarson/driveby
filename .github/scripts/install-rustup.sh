#!/usr/bin/env bash
# Installs rustup on a CI runner that lacks it (D-052, as tmdu's D-062): a fixed version of rustup-init,
# downloaded over HTTPS and checked against the SHA-256 below before it runs. The toolchain itself
# comes afterwards from `rustup toolchain install`, which reads rust-toolchain.toml.
#
# To move to a newer rustup: set VERSION, then replace each hash with the one published at
# https://static.rust-lang.org/rustup/archive/$VERSION/<triple>/rustup-init[.exe].sha256
set -euo pipefail

if command -v rustup >/dev/null; then
  exit 0
fi

VERSION=1.29.3

case "$RUNNER_OS-$RUNNER_ARCH" in
  Linux-X64) triple=x86_64-unknown-linux-gnu
    sha=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55 ;;
  Linux-ARM64) triple=aarch64-unknown-linux-gnu
    sha=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282 ;;
  macOS-X64) triple=x86_64-apple-darwin
    sha=bc107f1fb0228de7fa32413c89c1b305cea9cd256e94b01150cd054128145429 ;;
  macOS-ARM64) triple=aarch64-apple-darwin
    sha=63752a1919a3a4793173ec70f8f212621a7ce38ba6a246095984482f4de20f9f ;;
  Windows-X64) triple=x86_64-pc-windows-msvc
    sha=38027d51d69a5d05493627a0634dbea52d6cd793c8f072d2373d3f4163eec7db ;;
  Windows-ARM64) triple=aarch64-pc-windows-msvc
    sha=407e0d72f81d26a01f9d032b8317908cbb2917ba22765474b682b41390792ad9 ;;
  *) echo "install-rustup.sh: no pinned rustup-init for $RUNNER_OS $RUNNER_ARCH" >&2; exit 1 ;;
esac

file=rustup-init
bin_dir="$HOME/.cargo/bin"
if [ "$RUNNER_OS" = Windows ]; then
  file=rustup-init.exe
  bin_dir="$USERPROFILE\\.cargo\\bin"
fi

dir=$(mktemp -d)
curl --proto '=https' --tlsv1.2 -sSfLo "$dir/$file" \
  "https://static.rust-lang.org/rustup/archive/$VERSION/$triple/$file"

if command -v sha256sum >/dev/null; then
  actual=$(sha256sum "$dir/$file" | cut -d' ' -f1)
else
  actual=$(shasum -a 256 "$dir/$file" | cut -d' ' -f1)
fi
if [ "$actual" != "$sha" ]; then
  echo "install-rustup.sh: $file has SHA-256 $actual, expected $sha" >&2
  exit 1
fi

chmod +x "$dir/$file"
"$dir/$file" -y --default-toolchain none --profile minimal
rm -r "$dir"
echo "$bin_dir" >> "$GITHUB_PATH"
