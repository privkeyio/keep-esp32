# Vendored, patched crates

`crypto-bigint` and `k256` are vendored here and wired in with
`[patch.crates-io]` in `../Cargo.toml`, so that the field and scalar arithmetic
in the device build does not branch on secrets.

| Crate | Version | crates.io `.crate` SHA-256 (the `Cargo.lock` checksum before patching) |
|---|---|---|
| crypto-bigint | 0.5.5 | `0dc92fb57ca44df6db8059111ab3af99a63d5d0f8375d9972e319a379c6bab76` |
| k256 | 0.13.4 | `f6e3919bbaa2945715f0bb6d3934a173d1e9a59ac23767fbaaef277265a7411b` |

Each directory is the upstream `.crate` extracted as-is, plus
`branch-free-carry.patch`. Nothing else differs.

## Why

The ESP32-S3 is Xtensa, which has no set-on-less-than instruction. LLVM lowers
the carry of a `u64` add on a 32-bit target, an `overflowing_add` flag, and an
`a < b` or `a == b` value to a conditional branch over a `mov`
(`bltu x, y, +1; mov.n c, 0`), whose direction is the carry bit. A disassembly
of the shipped `libfrost_tr.a` found these on secret data throughout:
crypto-bigint's `Limb::adc`/`sbb`/`mac` (so `Uint::add_mod`, `sub_mod`,
`neg_mod`, `wrapping_sub`, and k256's `Scalar::from_repr`, `is_high`, `reduce`),
k256's 32-bit scalar code (`scalar/wide32.rs`, about 245 branches in
`Scalar::mul` with its reduction), its 32-bit field code (`field_10x26.rs`, 121
in `mul` and 77 in `square`, run on point coordinates during `k * G` of the
FROST nonce), and the scalar multiplication's constant-time table lookup,
which compared the secret nonce digit with a branch. Nonce bits leaking through
timing is the worst case: a few bits per signature are enough for lattice key
recovery.

No upstream release is reachable: frost-secp256k1-tr 3.0.0 pins k256 0.13.4,
which uses crypto-bigint 0.5; crypto-bigint's fix (RUSTSEC-2026-0387) is in
0.7.9 and needs k256 0.14, and would not touch k256's own field and scalar code.

## What the patch changes

Every carry, borrow and comparison is computed from the operand and result
bits (Hacker's Delight, chapter 2) instead of from a double-width sum or a
compare. Results are unchanged.

- crypto-bigint `src/limb.rs`: new `add_carry` and `sub_borrow`.
  `limb/add.rs` `Limb::adc`, `limb/sub.rs` `Limb::sbb`, `limb/mul.rs`
  `Limb::mac` use them in place of `WideWord` sums (one implementation on all
  targets, so the 64-bit host tests run it too). `limb/cmp.rs`
  `Limb::ct_is_nonzero` puts `core::hint::black_box` on `x | -x`, because LLVM
  folds that idiom back into `x != 0`.
- k256 `src/arithmetic/carry32.rs` (new): `add_carry`, `add64` (a `u64` add on
  32-bit halves), `is_nonzero`, `eq`, `lt`. The comparisons pass through
  `black_box` before and after the sign-bit shift; with only one barrier LLVM
  rebuilt a compare from the 0/1 result combined with `^`/`&`. Has its own
  tests (edge values and a fixed-seed LCG against native arithmetic).
- k256 `scalar/wide32.rs`: `sumadd`, `sumadd_fast`, `muladd`, `muladd_fast` use
  `add_carry` instead of `overflowing_add`; the final 258-to-256-bit step of
  `reduce_impl` uses the same `(c0, c1)` accumulator instead of a `u64`.
- k256 `field/field_10x26.rs`: every `u64` accumulation in `mul_inner` goes
  through `sum64!` (`add64`); `get_overflow`, `normalizes_to_zero` and
  `is_zero` use `is_nonzero`/`eq`/`lt` instead of `==`, `!=` and `>`.
- k256 `mul.rs`: `LookupTable::select` compares the digit with `carry32::eq`
  instead of subtle's `u8::ct_eq`, which compiled to a branch on Xtensa.

## How it is checked

- `scripts/check-ct-branches.py` disassembles the device archive and fails if
  the listed field, scalar and point functions contain any conditional branch
  other than a loop counter. `scripts/build-frost-tr.sh` runs it on every device
  build (CI, release, `Dockerfile.reproducible`).
- The host tests (`scripts/build-frost-tr.sh --docker --test`) run on x86_64,
  where k256 uses its 64-bit code and none of `wide32.rs`/`field_10x26.rs`.
  To run the crate's tests, including the FROST vectors, on the 32-bit code
  that ships:

  ```sh
  rustup target add i686-unknown-linux-musl
  CARGO_TARGET_I686_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    cargo test --lib --locked --target i686-unknown-linux-musl \
    --manifest-path components/frost_tr/rust/Cargo.toml
  ```

  The vendored crates' own suites (proptests of field and scalar arithmetic
  against `num-bigint`) pass the same way from a scratch workspace that holds
  both directories with `crypto-bigint` patched in.

## Verifying the vendored source

```sh
cd "$(mktemp -d)"
for c in crypto-bigint/0.5.5 k256/0.13.4; do
  curl -sSfL "https://static.crates.io/crates/${c%/*}/${c%/*}-${c#*/}.crate" | tar -xz
done
patch -p1 < /path/to/vendor/branch-free-carry.patch
diff -r crypto-bigint-0.5.5 /path/to/vendor/crypto-bigint-0.5.5
diff -r k256-0.13.4 /path/to/vendor/k256-0.13.4
```

Check the downloaded `.crate` files against the SHA-256 values above before
extracting. After editing a vendored file, regenerate the patch the same way in
reverse (`git diff --no-index --no-prefix` between the pristine and patched
trees).

## Advisories

cargo-deny matches advisories only against registry crates, so with these path
patches it no longer reports RUSTSEC-2026-0387 for crypto-bigint 0.5.5. The
advisory covers more than this patch does (division, Montgomery
multiplication, `UintRef`, `BoxedMontyForm`); none of those are reachable from
the `ftr_*` exports, but nothing re-checks that automatically. Re-read the
advisory list for both crates when touching this directory.

So that this acceptance covers only the reviewed code,
`scripts/check-vendored-crates.py` (run in CI next to cargo-deny, with its
self-test `scripts/test-vendored-crates.sh`) fails if this directory holds any
crate or version other than the two above, if `Cargo.lock` resolves either
crate to anything but the path copy (another version, a registry copy beside
it, or a `[[patch.unused]]`), or if either tree differs from the crates.io
`.crate` (SHA-256 above) with `branch-free-carry.patch` applied. Moving to a
new version means re-reviewing the patch, re-running `check-ct-branches.py`,
re-assessing the advisories, and updating the pins in that script and the
table above.

## When to remove

Remove this directory and the `[patch.crates-io]` section when frost moves to
k256 0.14 or later and a release of it and crypto-bigint is shown branch-free
on Xtensa by `scripts/check-ct-branches.py`.
