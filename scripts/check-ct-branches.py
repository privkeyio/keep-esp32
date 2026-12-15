#!/usr/bin/env python3
# SPDX-FileCopyrightText: © 2026 PrivKey LLC
# SPDX-License-Identifier: MIT
"""Fail if the secret-handling arithmetic in libfrost_tr.a branches on data.

Xtensa has no set-on-less-than instruction, so LLVM turns the carry of a u64
add, an `overflowing_add` flag, or an `a < b` / `a == b` value into a
conditional branch over a `mov`. In field and scalar arithmetic the branch
direction is a bit of the secret (the signing share or the FROST nonce), which
leaks through timing. The vendored crypto-bigint and k256 under
components/frost_tr/rust/vendor/ are patched to avoid this; see the README
there. This check disassembles the built archive and holds that line.

Rule, per function listed in CHECKED: every conditional branch must be a loop
back-edge that compares a register against an immediate or zero (the limb
loops, `bnei a7, 32, <back>`; the squaring runs, `bnez a4, <back>`) or a
zero-overhead `loop*` instruction. Anything else is reported, unless ALLOWED
records it as a known public branch.
Every listed function must be present, so a rename or a change in inlining
fails here instead of silently checking nothing.

Limits: it reads the shipped Xtensa code only, and only the functions listed.
It says nothing about memory access patterns, or about power and EM leakage.

scripts/build-frost-tr.sh runs it on every device build, inside the pinned
toolchain image whose objdump it uses. By hand, in that image:

    python3 -I scripts/check-ct-branches.py components/frost_tr/lib/libfrost_tr.a
"""

import argparse
import re
import shutil
import subprocess
import sys

# Demangled names as objdump -C prints them for the archive's objects.
CHECKED = [
    # crypto-bigint, reached through k256's Scalar add/sub/neg and reductions.
    "<crypto_bigint::uint::Uint<8>>::add_mod",
    "<crypto_bigint::uint::Uint<8>>::sub_mod",
    "<crypto_bigint::uint::Uint<8>>::neg_mod",
    "<crypto_bigint::uint::Uint<8>>::wrapping_sub",
    "<crypto_bigint::uint::Uint<8>>::wrapping_add",
    "<crypto_bigint::uint::Uint<8> as crypto_bigint::traits::Zero>::is_zero",
    # k256 scalars mod n (signing share, nonce, challenge products).
    "<k256::arithmetic::scalar::Scalar>::mul",
    "<k256::arithmetic::scalar::wide::WideScalar>::reduce_impl",
    "<k256::arithmetic::scalar::wide::WideScalar>::mul_shift_vartime",
    "<k256::arithmetic::scalar::Scalar as ff::PrimeField>::from_repr",
    "<k256::arithmetic::scalar::Scalar as elliptic_curve::scalar::IsHigh>::is_high",
    "<k256::arithmetic::scalar::Scalar as elliptic_curve::ops::Reduce<crypto_bigint::uint::Uint<8>>>::reduce",
    "<k256::arithmetic::scalar::Scalar as subtle::ConstantTimeEq>::ct_eq",
    "<elliptic_curve::scalar::primitive::ScalarPrimitive<k256::Secp256k1>>::new",
    "<k256::arithmetic::scalar::Scalar>::invert",
    # k256 field elements: point coordinates during k*G of the secret nonce.
    "<k256::arithmetic::field::field_10x26::FieldElement10x26>::mul",
    "<k256::arithmetic::field::FieldElement>::square",
    "<k256::arithmetic::field::field_10x26::FieldElement10x26>::normalize",
    "<k256::arithmetic::field::field_10x26::FieldElement10x26>::normalize_weak",
    "<k256::arithmetic::field::field_10x26::FieldElement10x26>::get_overflow",
    "<k256::arithmetic::field::field_10x26::FieldElement10x26>::add_modulus_correction",
    "<k256::arithmetic::field::FieldElement>::normalizes_to_zero",
    "<k256::arithmetic::field::FieldElement>::invert",
    # k256 scalar multiplication: the constant-time table lookup and the
    # point formulas it feeds.
    "<k256::arithmetic::mul::LookupTable>::select",
    "<k256::arithmetic::mul::Radix16Decomposition<33>>::new",
    "<k256::arithmetic::projective::ProjectivePoint>::double",
    "<k256::arithmetic::projective::ProjectivePoint>::add",
    "<k256::arithmetic::projective::ProjectivePoint as subtle::ConditionallySelectable>::conditional_select",
]

# function -> number of non-loop conditional branches that are known public.
ALLOWED = {
    # `modulus_minus_one` is a compile-time choice of the caller, not data.
    "<k256::arithmetic::scalar::wide::WideScalar>::reduce_impl": 1,
    # Loop back-edges whose bound sits in a register (`j` in 1..9, the 15
    # nibble pairs), not an immediate.
    "<k256::arithmetic::mul::LookupTable>::select": 1,
    "<k256::arithmetic::mul::Radix16Decomposition<33>>::new": 1,
}

COND = re.compile(
    r"\t(beq|bne|blt|bge|bltu|bgeu|bany|bnone|ball|bnall|bbc|bbs"
    r"|beqi|bnei|blti|bgei|bltui|bgeui|bbci|bbsi"
    r"|beqz|bnez|bgez|bltz|bt|bf|loop|loopnez|loopgtz)(\.n|\.w15|\.w18)?\t(.*)$"
)
COUNTER = {"beqi", "bnei", "blti", "bgei", "bltui", "bgeui", "beqz", "bnez"}
LOOP = {"loop", "loopnez", "loopgtz"}


def functions(text):
    name, body = None, []
    for line in text.splitlines():
        m = re.match(r"^[0-9a-f]+ <(.*)>:$", line)
        if m:
            if name is not None:
                yield name, body
            name, body = m.group(1), []
        elif name is not None and re.match(r"^\s+[0-9a-f]+:\t", line):
            body.append(line)
    if name is not None:
        yield name, body


def offenders(body):
    out = []
    for line in body:
        m = COND.search(line)
        if not m:
            continue
        op, operands = m.group(1), m.group(3)
        if op in LOOP:
            continue
        addr = int(line.split(":", 1)[0], 16)
        t = re.search(r"\b([0-9a-f]+) <", operands)
        target = int(t.group(1), 16) if t else None
        if op in COUNTER and target is not None and target < addr:
            continue
        out.append(line.strip())
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("archive", help="path to libfrost_tr.a (Xtensa)")
    ap.add_argument("--objdump", default="xtensa-esp32s3-elf-objdump")
    args = ap.parse_args()

    objdump = shutil.which(args.objdump) or args.objdump
    text = subprocess.run(
        [objdump, "-d", "-C", args.archive], check=True, capture_output=True, text=True
    ).stdout

    seen = {name: 0 for name in CHECKED}
    failed = False
    for name, body in functions(text):
        if name not in seen:
            continue
        seen[name] += 1
        bad = offenders(body)
        if len(bad) > ALLOWED.get(name, 0):
            failed = True
            print(f"FAIL {name}: {len(bad)} data-dependent branch(es), {ALLOWED.get(name, 0)} allowed")
            for line in bad:
                print(f"    {line}")

    for name, count in seen.items():
        if count == 0:
            failed = True
            print(f"FAIL {name}: not found in {args.archive} (renamed or inlined? update CHECKED)")

    if failed:
        print("check-ct-branches: secret-dependent branches in libfrost_tr.a; see components/frost_tr/rust/vendor/README.md")
        return 1
    print(f"check-ct-branches: OK ({sum(seen.values())} instances of {len(CHECKED)} functions branch only on loop counters)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
