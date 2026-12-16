#!/usr/bin/env bash
# SPDX-FileCopyrightText: © 2026 PrivKey LLC
# SPDX-License-Identifier: MIT
#
# Runs the vendored crypto-bigint and k256 test suites (unit tests, including
# the patch's carry32 and limb tests and k256's field and scalar proptests,
# and crypto-bigint's integration tests, including tests/proptests.rs, which
# checks wrapping and modular add/sub/mul against num-bigint) on a 32-bit
# target, where k256 uses the patched field_10x26.rs and wide32.rs that ship
# on the device.
#
# The two crates are copied into a scratch workspace with crypto-bigint
# patched in, so k256 is tested against the vendored copy, not the registry
# one. The vendored crates have no lockfile of their own: their
# dev-dependencies resolve fresh on each run, held to versions that support
# their rust-version by the MSRV-aware resolver. The working tree is never
# modified.
#
#   scripts/vendored-crate-tests.sh            (needs rustup and network access)
#   RUST_TOOLCHAIN=1.95.0 TARGET=i686-unknown-linux-musl scripts/vendored-crate-tests.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENDOR="$ROOT/components/frost_tr/rust/vendor"
TOOLCHAIN="${RUST_TOOLCHAIN:-1.95.0}"
TARGET="${TARGET:-i686-unknown-linux-musl}"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cp -r "$VENDOR/crypto-bigint-0.5.5" "$VENDOR/k256-0.13.4" "$WORK/"
cat > "$WORK/Cargo.toml" <<'EOF'
[workspace]
members = ["crypto-bigint-0.5.5", "k256-0.13.4"]
resolver = "3"

[patch.crates-io]
crypto-bigint = { path = "crypto-bigint-0.5.5" }
EOF

export CARGO_TARGET_I686_UNKNOWN_LINUX_MUSL_LINKER="${CARGO_TARGET_I686_UNKNOWN_LINUX_MUSL_LINKER:-rust-lld}"
export CARGO_TARGET_DIR="$WORK/target"
cargo "+$TOOLCHAIN" test --lib --tests --target "$TARGET" --manifest-path "$WORK/Cargo.toml" \
    -p crypto-bigint -p k256
