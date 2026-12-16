#!/usr/bin/env bash
# SPDX-FileCopyrightText: © 2026 PrivKey LLC
# SPDX-License-Identifier: MIT
#
# Self-test for check-vendored-crates.py.
#
# Runs the guard on throwaway copies of components/frost_tr/rust (Cargo.toml,
# Cargo.lock, vendor/) and of an advisory database, each with one defect, and
# requires it to fail AND name the defect; a guard failing for an unrelated
# reason (say, no network) must not count as a detection. The working tree is
# never modified.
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
    DB="$TMPD/db$n"
    mkdir -p "$W"
    cp -r "$SRC/Cargo.toml" "$SRC/Cargo.lock" "$SRC/vendor" "$W/"
    advisory crypto-bigint RUSTSEC-2026-0387 'patched = [">= 0.7.6"]'
}

# A fixture advisory database: the accepted RUSTSEC-2026-0387 only, unless a
# case adds to it. The real database is read by the guard's own CI step.
advisory() {  # advisory <crate> <id> <versions-toml> [extra advisory-table lines]
    mkdir -p "$DB/crates/$1"
    printf '```toml\n[advisory]\nid = "%s"\npackage = "%s"\ndate = "2026-01-01"\n%s\n[versions]\n%s\n```\n\n# Test\n' \
        "$2" "$1" "${4:-}" "$3" > "$DB/crates/$1/$2.md"
}

# expect <pass|fail> <pattern> <description>; runs the guard on $W.
expect() {
    local want="$1" pattern="$2" desc="$3" out rc
    out=$(python3 -I "$GUARD" "$W" --advisory-db "$DB" 2>&1); rc=$?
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

fresh
cp "$W/vendor/k256-0.13.4/src/lib.rs" "$TMPD/lib.rs.copy$n"
ln -sf "$TMPD/lib.rs.copy$n" "$W/vendor/k256-0.13.4/src/lib.rs"
expect fail "vendor/k256-0.13.4/src/lib.rs: not a regular file" "vendored file replaced by a symlink to identical content"

fresh
mkdir -p "$W/.cargo"
printf 'paths = ["/elsewhere/k256"]\n' > "$W/.cargo/config.toml"
expect fail ".cargo/config.toml: cargo configuration in the source tree" "cargo config path override"

fresh
advisory k256 RUSTSEC-2099-0001 'patched = [">= 0.13.5"]'
expect fail "RUSTSEC-2099-0001: k256 0.13.4 is affected" "new advisory against the pinned k256"

fresh
advisory crypto-bigint RUSTSEC-2099-0002 'patched = ["^0.5.6", ">= 0.6.1"]'
expect fail "RUSTSEC-2099-0002: crypto-bigint 0.5.5 is affected" "new advisory against the pinned crypto-bigint"

fresh
advisory k256 RUSTSEC-2099-0003 'patched = [">= 0.13.4"]'
advisory k256 RUSTSEC-2099-0004 'unaffected = ["< 0.13.0"]
patched = ["^0.13.4"]'
advisory crypto-bigint RUSTSEC-2099-0005 'patched = []' 'withdrawn = "2099-01-02"'
expect pass "" "advisories the pinned versions are patched for, or withdrawn"

# Partial versions mean what they mean to Cargo: `> 0.13` is `>= 0.14.0`.
fresh
advisory k256 RUSTSEC-2099-0006 'patched = ["> 0.13"]'
expect fail "RUSTSEC-2099-0006: k256 0.13.4 is affected" "patched '> 0.13' does not cover 0.13.4"

fresh
advisory crypto-bigint RUSTSEC-2099-0007 'unaffected = ["<= 0.4"]
patched = ["> 0.5"]'
expect fail "RUSTSEC-2099-0007: crypto-bigint 0.5.5 is affected" "unaffected '<= 0.4' and patched '> 0.5' miss 0.5.5"

fresh
advisory k256 RUSTSEC-2099-0008 'unaffected = ["<= 0.13"]'
advisory crypto-bigint RUSTSEC-2099-0009 'patched = ["~0.5", "=0.4"]'
expect pass "" "partial '<= 0.13' and '~0.5' cover the pinned versions"

fresh
rm -r "$DB/crates"
expect fail "not a RustSec advisory database" "advisory database missing"

if [ $fails -ne 0 ]; then
    echo "FAIL: $fails case(s)"
    exit 1
fi
echo "OK: all cases"
