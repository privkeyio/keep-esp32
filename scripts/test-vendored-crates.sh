#!/usr/bin/env bash
# SPDX-FileCopyrightText: © 2026 PrivKey LLC
# SPDX-License-Identifier: MIT
#
# Self-test for check-vendored-crates.py.
#
# Runs the guard on throwaway copies of components/frost_tr/rust (Cargo.toml,
# Cargo.lock, vendor/), each with one defect, and requires it to fail AND name
# the defect; a guard failing for an unrelated reason (say, no network) must not
# count as a detection. The working tree is never modified.
set -uo pipefail

cd "$(dirname "$0")/.." || { echo "FAIL: cannot cd to the repo root"; exit 1; }
GUARD=scripts/check-vendored-crates.py
SRC=components/frost_tr/rust
[ -f "$GUARD" ] || { echo "FAIL: $GUARD not found"; exit 1; }

TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
fails=0
n=0

fresh() {
    n=$((n + 1))
    W="$TMPD/case$n"
    mkdir -p "$W"
    cp -r "$SRC/Cargo.toml" "$SRC/Cargo.lock" "$SRC/vendor" "$W/"
}

# expect <pass|fail> <pattern> <description>; runs the guard on $W.
expect() {
    local want="$1" pattern="$2" desc="$3" out rc
    out=$(python3 -I "$GUARD" "$W" 2>&1); rc=$?
    if [ "$want" = pass ]; then
        if [ $rc -eq 0 ]; then echo "  ok: $desc"; else
            echo "  FAIL: $desc: guard rejected it:"; echo "$out" | sed 's/^/    /'; fails=$((fails + 1)); fi
    elif [ $rc -ne 0 ] && grep -qF -- "$pattern" <<<"$out"; then
        echo "  ok: $desc"
    else
        echo "  FAIL: $desc: expected a failure naming '$pattern', got rc=$rc:"
        echo "$out" | sed 's/^/    /'; fails=$((fails + 1))
    fi
}

echo "check-vendored-crates self-test"

fresh
expect pass "" "unmodified copy passes"

fresh
cp -r "$W/vendor/crypto-bigint-0.5.5" "$W/vendor/crypto-bigint-0.5.6"
expect fail "vendor/crypto-bigint-0.5.6: not a pinned vendored crate" "second crypto-bigint directory"

fresh
sed -i 's/^version = "0.5.5"$/version = "0.5.6"/' "$W/vendor/crypto-bigint-0.5.5/Cargo.toml"
expect fail "declares crypto-bigint 0.5.6, expected crypto-bigint 0.5.5" "crypto-bigint version bumped in place"

fresh
sed -i 's/^version = "0.13.4"$/version = "0.13.5"/' "$W/vendor/k256-0.13.4/Cargo.toml"
expect fail "declares k256 0.13.5, expected k256 0.13.4" "k256 version bumped in place"

fresh
printf '\n// unreviewed\n' >> "$W/vendor/k256-0.13.4/src/lib.rs"
expect fail "src/lib.rs" "vendored file edited outside the patch"

fresh
cat >> "$W/Cargo.lock" <<'EOF'

[[package]]
name = "crypto-bigint"
version = "0.5.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0000000000000000000000000000000000000000000000000000000000000000"
EOF
expect fail "Cargo.lock: crypto-bigint 0.5.6 from registry" "registry crypto-bigint beside the path copy"

fresh
cat >> "$W/Cargo.lock" <<'EOF'

[[patch.unused]]
name = "k256"
version = "0.13.4"
EOF
expect fail "[[patch.unused]] k256" "unused [patch] entry"

fresh
sed -i '/^k256 = { path = "vendor\/k256-0.13.4" }$/d' "$W/Cargo.toml"
expect fail "Cargo.toml: [patch] must be exactly" "k256 dropped from [patch.crates-io]"

if [ $fails -ne 0 ]; then
    echo "FAIL: $fails case(s)"
    exit 1
fi
echo "OK: all cases"
