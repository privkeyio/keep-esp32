#!/usr/bin/env python3
# SPDX-FileCopyrightText: © 2026 PrivKey LLC
# SPDX-License-Identifier: MIT
"""Fail if code reachable from libfrost_tr.a's secret-handling exports branches on data.

Xtensa has no set-on-less-than instruction, so LLVM turns the carry of a u64
add, an `overflowing_add` flag, or an `a < b` / `a == b` value into a
conditional branch over a `mov`. In field and scalar arithmetic the branch
direction is a bit of the secret (the signing share or the FROST nonce), which
leaks through timing. The vendored crypto-bigint and k256 under
components/frost_tr/rust/vendor/ are patched to avoid this; see the README
there. This check disassembles the built archive and holds that line.

How: the archive is linked with --gc-sections, keeping every ftr_* export, and
the call graph is walked from the exports in ROOTS (those that take the key
package or the nonces). Calls go through `l32r aN, <literal>` + `callx8 aN`,
so every literal that holds a function's address is an edge, as is every
direct call or jump into another function. Each reachable function is then
held to one of two rules:

  - Arithmetic (CHECKED, and every function of the crates in STRICT: k256's
    arithmetic, crypto-bigint, elliptic-curve's scalars, and any impl of a
    subtle, ff or group trait or in those crates):
    no conditional branch at all, except a zero-overhead `loop*`, a loop
    back-edge that compares a register against an immediate or zero
    (`bnei a7, 32, <back>`, `bnez a4, <back>`) where the loop body steps that
    register in place with addi/addi.n, and the branches PINNED for the
    function, each matched by its own instruction pattern exactly once.
  - Everything else (frost-core, frost_tr, the hashes, serialization, alloc,
    core): no select diamond, the shape the carry and comparison lowering
    produces: a forward branch over one to three instructions that neither
    store, call nor jump, or the two-sided form where those instructions end
    in a jump over one to three more (`bltu; movi 0; j E; movi 1; E:`).
    Control flow written in the source is not what this
    check is about; the k256 and frost code keeps secrets out of it by design.

A function that breaks its rule passes only if it matches an entry of PUBLIC,
an allowlist of code that branches on public data only, each entry with the
exact number of such branches across the functions it matches and the reason.
A changed count fails, so new code there is looked at again. CHECKED functions
are never allowlisted and must each be present and reachable, so a rename or a
change in inlining fails here instead of silently checking nothing; a PUBLIC
entry that matches nothing fails too.

Limits: it reads the shipped Xtensa code only. A call through a function
pointer loaded from data (a vtable) is not followed; on these paths that is
core::fmt, reached only to format a panic. A loop whose trip count is secret
would pass the loop rule. It says nothing about memory access patterns, or
about power and EM leakage, and holds for this build only: the pinned image
and the crate's release profile (opt-level "s", no overflow checks).

scripts/build-frost-tr.sh runs it on every device build, inside the pinned
toolchain image whose binutils it uses. By hand, in that image:

    python3 -I scripts/check-ct-branches.py components/frost_tr/lib/libfrost_tr.a

scripts/test-ct-branches.py is its self-test (no toolchain needed).
"""

import argparse
import bisect
import os
import re
import shutil
import subprocess
import sys
import tempfile

TIMEOUT = 300

# Exports that take the key package (signing share) or the nonces. The others
# (ftr_init, ftr_selftest on fixed vectors, ftr_kfp_rendezvous,
# ftr_kfp_session_id, ftr_kfp_salt_binds) only see public data.
ROOTS = [
    "ftr_key_package_import",
    "ftr_key_package_from_legacy",
    "ftr_commit",
    "ftr_sign",
    "ftr_kfp_transport_pubkey",
    "ftr_kfp_announce_proof",
    "ftr_kfp_seal",
    "ftr_kfp_open",
    "ftr_kfp_sign_event",
]

# Demangled names as objdump -C prints them. Must be reachable and branch-free.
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
    "<k256::arithmetic::projective::ProjectivePoint>::neg",
    "<k256::arithmetic::projective::ProjectivePoint as core::ops::arith::Neg>::neg",
    "<k256::arithmetic::projective::ProjectivePoint>::to_affine",
    "<k256::arithmetic::projective::ProjectivePoint>::to_affine_internal",
    "<k256::arithmetic::field::FieldElement>::to_bytes",
    "<k256::arithmetic::field::field_10x26::FieldElement10x26 as subtle::ConstantTimeEq>::ct_eq",
    # Turning secret bytes into a scalar, and a scalar into a key.
    "<elliptic_curve::scalar::nonzero::NonZeroScalar<k256::Secp256k1>>::from_repr",
    "<crypto_bigint::ct_choice::CtChoice>::from_lsb",
    "<subtle::Choice as core::convert::From<crypto_bigint::ct_choice::CtChoice>>::from",
    "<k256::schnorr::signing::SigningKey as core::convert::From<elliptic_curve::scalar::nonzero::NonZeroScalar<k256::Secp256k1>>>::from",
    # z_i = d_i + rho_i * e_i + lambda_i * s_i * c, on the share and the nonces.
    "frost_core::round2::compute_signature_share::<frost_secp256k1_tr::Secp256K1Sha256TR>",
]

# function -> branches that are known public, each pinned by mnemonic, operand
# pattern and position; each pin must match exactly one branch.
#   where: "entry" (within the first 4 instructions, forward), or "loop"
#   (backward, first register stepped by addi in the loop body, second
#   register not written there: a counter against a loop-invariant bound).
PINNED = {
    # `modulus_minus_one` (third argument, a4) is a compile-time choice of the
    # caller, not data.
    "<k256::arithmetic::scalar::wide::WideScalar>::reduce_impl": [
        ("beqz", r"a4", "entry"),
    ],
    # The `j` in 1..9 loop and the 15 nibble-pair loop: bounds sit in a
    # register, not an immediate.
    "<k256::arithmetic::mul::LookupTable>::select": [
        ("bne", r"a\d+, a\d+", "loop"),
    ],
    "<k256::arithmetic::mul::Radix16Decomposition<33>>::new": [
        ("bne", r"a\d+, a\d+", "loop"),
    ],
}

# Every reachable function whose name matches one of these is held to the
# arithmetic rule, like CHECKED, but may be allowlisted in PUBLIC.
STRICT = re.compile(
    r"<*(k256::arithmetic|crypto_bigint|elliptic_curve::scalar|subtle|ff|group)::.*"
    r"|<.* as (subtle|ff|group)::.*"
    r"|<*k256::schnorr::signing::SigningKey as core::convert::From<.*"
    r"|<frost_secp256k1_tr::Secp256K1Sha256TR as frost_core::traits::Ciphersuite>::compute_signature_share"
)

# (pattern, exact number of rule-breaking branches across every reachable
# function it matches, why they only see public data). Patterns are full
# matches against the demangled name; a function counts toward the first
# entry it matches. Each reason was checked against the disassembly.
PUBLIC = [
    # Arithmetic-tier functions that branch on public values only.
    (r"<k256::arithmetic::scalar::Scalar as frost_core::scalar_mul::NonAdjacentForm<.*>>::non_adjacent_form"
     r"|<k256::arithmetic::projective::ProjectivePoint as frost_core::scalar_mul::VartimeMultiscalarMul<.*",
     45, "frost-core's variable-time multiscalar multiplication, used only to verify signature shares "
     "against public commitments, binding factors and verifying shares"),
    (r"k256::arithmetic::mul::lincomb|<k256::arithmetic::mul::LookupTable as core::convert::From<.*>>::from",
     13, "loop bounds (number of points, 8 table entries) and bounds checks into panics; the digits "
     "are selected by LookupTable::select, which is CHECKED"),
    (r"<k256::arithmetic::affine::AffinePoint as (group::GroupEncoding>::from_bytes"
     r"|elliptic_curve::sec1::FromEncodedPoint<k256::Secp256k1>>::from_encoded_point"
     r"|elliptic_curve::sec1::ToEncodedPoint<k256::Secp256k1>>::to_encoded_point)",
     8, "SEC1 parsing of public points (tag, validity) and the encoding loop"),
    (r"<k256::arithmetic::scalar::Scalar>::to_bytes|<crypto_bigint::uint::Uint<8>>::from_be_slice",
     4, "the limb loop's end test and the slice-length check"),
    (r"<k256::arithmetic::(scalar::Scalar|projective::ProjectivePoint) as core::cmp::PartialEq>::eq"
     r"|<elliptic_curve::scalar::nonzero::NonZeroScalar<k256::Secp256k1> as core::convert::TryFrom<&\[u8\]>>::try_from",
     5, "the bool of a constant-time comparison or validity check, which the caller acts on; and "
     "the slice-length check"),
    (r"<frost_secp256k1_tr::Secp256K1Sha256TR as frost_core::traits::Ciphersuite>::compute_signature_share",
     1, "whether the group key has even y, which decides whether the share is negated"),
    # Hashing: block counters and buffer positions, which depend on lengths only.
    (r"sha2::sha512::.*",
     573, "SHA-512 only runs in HMAC-SHA512 for BIP-32 public derivation (frost_tr::bip32), over the "
     "public chain code, public key and index; its u64 additions lower to carry diamonds"),
    (r"k256::schnorr::tagged_hash|<k256::schnorr::signing::SigningKey>::sign_raw"
     r"|<digest::core_api::wrapper::CoreWrapper<.*",
     16, "the SHA-256 u64 block counter, inlined or in digest's update (message length)"),
    (r"<k256::schnorr::verifying::VerifyingKey>::verify_raw",
     4, "verification of a signature over public data"),
    (r"<hkdf::HkdfExtract<.*>>::new|elliptic_curve::hash2curve::hash2field::hash_to_field::<.*",
     3, "whether a salt was given (HKDF), and a public result discriminant after hash_to_field's loop"),
    # Encoding and parsing of public wire formats.
    (r"<base64ct::alphabet::standard::Base64 as base64ct::encoding::Encoding>::(encode|decode::<.*>)"
     r"|base64ct::encoding::validate_last_block::<.*",
     10, "base64 of the NIP-44 payload, which is ciphertext; branches are on lengths and padding"),
    (r"<sec1::point::.*|<frost_core::Header<.*> as serde_core::de::Deserialize>::deserialize::<.*",
     3, "SEC1 tag and postcard header parsing"),
    # frost-core and frost_tr glue: identifiers, commitments, the group key.
    (r"frost_core::round2::sign::<.*|frost_core::compute_group_commitment::<.*"
     r"|frost_core::compute_lagrange_coefficient::<.*|frost_core::derive_interpolating_value::<.*"
     r"|<frost_core::SigningPackage<.*>>::binding_factor_preimages"
     r"|<frost_core::identifier::Identifier<.*> as core::cmp::Ord>::cmp"
     r"|<frost_core::.* as frost_secp256k1_tr::keys::EvenY>::(has_even_y|into_even_y)"
     r"|frost_core::round1::encode_group_commitments::<.*|frost_tr::signer::identifier_index",
     27, "participant identifiers, the signing package's commitments and the parity of the group "
     "key, all public; Option and Result discriminants"),
    (r"ftr_sign", 9, "the u128 SHA-512 block counter of the inlined BIP-32 HMAC (message length) "
     "and Option discriminants of the arguments"),
    (r"ftr_key_package_from_legacy", 1, "a bound check on the legacy blob's public header fields"),
    (r"ftr_kfp_seal|ftr_kfp_open", 5, "NIP-44 padding and base64 length arithmetic on public lengths"),
    # Library code over public structure.
    (r"<?core::slice::sort::.*|<?alloc::collections::btree::.*|compiler_builtins::int::specialized_div_rem::.*",
     163, "sorting and BTreeMaps keyed by public participant identifiers; u64 division in the sort's "
     "run-length heuristics"),
    (r"<alloc::raw_vec::RawVecInner>::.*|<alloc::borrow::Cow<.*> as core::ops::deref::Deref>::deref"
     r"|<core::option::Option<&u8>>::cloned|<generic_array::GenericArray<u8, .*",
     8, "capacities, lengths, and enum discriminants"),
    (r"<core::fmt::Formatter>::.*|core::str::count::.*", 9, "panic message formatting"),
]

COND = {
    "beq", "bne", "blt", "bge", "bltu", "bgeu", "bany", "bnone", "ball", "bnall", "bbc", "bbs",
    "beqi", "bnei", "blti", "bgei", "bltui", "bgeui", "bbci", "bbsi",
    "beqz", "bnez", "bgez", "bltz", "bt", "bf", "loop", "loopnez", "loopgtz",
}
COUNTER = {"beqi", "bnei", "blti", "bgei", "bltui", "bgeui", "beqz", "bnez", "bgez", "bltz"}
LOOP = {"loop", "loopnez", "loopgtz"}
CALLS = {"call0", "call4", "call8", "call12", "j"}

INSN = re.compile(r"^\s*([0-9a-f]+):\t[0-9a-f]+\s*\t([a-z_.][a-z0-9_.]*)(?:\t(.*))?$")
NM = re.compile(r"^([0-9a-f]+) ([0-9a-f]+) [TtWw] (.*)$")
HEX = re.compile(r"^ ([0-9a-f]{4,8}) ((?:[0-9a-f]{2,8} ?){1,4})")
LITERAL = re.compile(r"^a\d+, ([0-9a-f]+)\b")
LITERAL_VALUE = re.compile(r" \(([0-9a-f]+)(?: <.*>)?\)$")
TARGET = re.compile(r"(?:^|, )([0-9a-f]+)(?: <.*>)?$")


class Image:
    """Functions, their instructions and the image's bytes, from binutils text."""

    def __init__(self, disasm, nm, hexdump):
        self.names = {}
        self.size = {}
        for line in nm.splitlines():
            m = NM.match(line)
            if m:
                a = int(m.group(1), 16)
                self.size[a] = max(self.size.get(a, 0), int(m.group(2), 16))
                self.names.setdefault(a, []).append(m.group(3))
        self.starts = sorted(a for a in self.size if self.size[a] > 0)
        self.body = {a: [] for a in self.starts}
        for line in disasm.splitlines():
            m = INSN.match(line)
            if not m:
                continue
            addr = int(m.group(1), 16)
            f = self.containing(addr)
            if f is not None:
                self.body[f].append((addr, m.group(2), m.group(3) or "", line.strip()))
        self.mem = {}
        for line in hexdump.splitlines():
            m = HEX.match(line)
            if not m:
                continue
            a = int(m.group(1), 16)
            for w in m.group(2).split():
                for i in range(0, len(w), 2):
                    self.mem[a] = int(w[i:i + 2], 16)
                    a += 1

    def containing(self, addr):
        i = bisect.bisect_right(self.starts, addr) - 1
        if i >= 0 and addr < self.starts[i] + self.size[self.starts[i]]:
            return self.starts[i]
        return None

    def word(self, addr):
        try:
            return sum(self.mem[addr + i] << (8 * i) for i in range(4))
        except KeyError:
            return None

    def name(self, f):
        return self.names[f][0]

    def find(self, name):
        return [f for f in self.starts if name in self.names[f]]

    def callees(self, f):
        out = set()
        for addr, op, ops, _ in self.body[f]:
            t = None
            if op == "l32r":
                # objdump prints the literal's value for a linked image:
                # `l32r a8, 4000a8 <..> (434e34 <memcpy>)`; else read it.
                m, value = LITERAL.search(ops), LITERAL_VALUE.search(ops)
                if value:
                    v = int(value.group(1), 16)
                else:
                    v = self.word(int(m.group(1), 16)) if m else None
                if v in self.body:
                    t = v
            elif op in CALLS:
                m = TARGET.search(ops)
                if m:
                    t = self.containing(int(m.group(1), 16))
            if t is not None and t != f:
                out.add(t)
        return out

    def reachable(self, roots):
        seen, todo = set(), list(roots)
        while todo:
            f = todo.pop()
            if f in seen:
                continue
            seen.add(f)
            todo.extend(self.callees(f) - seen)
        return seen


def target_of(ops):
    m = TARGET.search(ops)
    return int(m.group(1), 16) if m else None


def regs(ops):
    return [r.strip() for r in ops.split(",")]


def steps(body, lo, hi, reg):
    """Whether an addi/addi.n in [lo, hi) adds to `reg` in place."""
    for addr, op, ops, _ in body:
        if lo <= addr < hi and op in ("addi", "addi.n"):
            r = regs(ops)
            if len(r) == 3 and r[0] == reg and r[1] == reg:
                return True
    return False


STORES = {"s8i", "s16i", "s32i", "s32i.n", "s32ri", "s32e", "s32nb", "ssi", "ssip", "ssx", "ssxp", "ssiu", "sdi"}


def writes(body, lo, hi, reg):
    """Whether any instruction in [lo, hi) may write `reg`: anything naming it
    first other than a store or branch, and any windowed call, which clobbers
    the registers it rotates through."""
    n = int(reg[1:]) if re.fullmatch(r"a\d+", reg) else None
    for addr, op, ops, _ in body:
        if not lo <= addr < hi:
            continue
        m = re.fullmatch(r"callx?(\d+)", op)
        if m and n is not None and int(m.group(1)) and n >= int(m.group(1)):
            return True
        if op.split(".")[0] not in COND and op not in STORES and regs(ops)[0] == reg:
            return True
    return False


def is_loop_counter(body, addr, op, ops):
    target = target_of(ops)
    if op not in COUNTER or target is None or target >= addr:
        return False
    return steps(body, target, addr, regs(ops)[0])


def matches_pin(body, index, op, ops, pin):
    pop, pattern, where = pin
    addr = body[index][0]
    target = target_of(ops)
    operands = re.sub(r",?\s*[0-9a-f]+(?: <.*>)?$", "", ops)
    if op.split(".")[0] != pop or not re.fullmatch(pattern, operands) or target is None:
        return False
    if where == "entry":
        return index < 4 and target > addr
    if where == "loop":
        r = regs(operands)
        return (target < addr and steps(body, target, addr, r[0])
                and not writes(body, target, addr, r[1]))
    return False


def offenders(body, pins=()):
    """Conditional branches that are neither loop back-edges nor pinned.

    Returns (offending lines, list of pins that did not match exactly once)."""
    bad, hits = [], [[] for _ in pins]
    for i, (addr, op, ops, line) in enumerate(body):
        base = op.split(".")[0]
        if base not in COND or base in LOOP:
            continue
        if is_loop_counter(body, addr, base, ops):
            continue
        matched = [k for k, p in enumerate(pins) if matches_pin(body, i, op, ops, p)]
        if matched:
            hits[matched[0]].append(line)
            continue
        bad.append(line)
    broken = [(pins[k], h) for k, h in enumerate(hits) if len(h) != 1]
    for _, h in broken:
        bad.extend(h[1:])
    return bad, broken


SKIP_SAFE = {"j", "jx", "ret", "retw", "ret.n", "retw.n", "l32r"} | STORES


def safe_run(body, k, end):
    """Index after a run of 0-3 instructions from body[k] up to address `end`
    that do not store, call, jump or branch; None if there is no such run."""
    start = k
    while k < len(body) and body[k][0] < end:
        o = body[k][1]
        if o.split(".")[0] in COND or o in SKIP_SAFE or o.startswith("call") or k - start >= 3:
            return None
        k += 1
    return k if k < len(body) and body[k][0] == end else None


def is_diamond(body, index):
    """A value select, the shape of a lowered carry or comparison: a forward
    branch over 1-3 instructions that do not store, call, jump or branch
    (`bltu a, b, T; movi c, 0; T:`), or the two-sided form whose fall-through
    arm of 0-3 such instructions ends in a jump over the taken arm of 1-3
    (`bltu a, b, T; movi c, 0; j E; T: movi c, 1; E:`)."""
    addr, op, ops, _ = body[index]
    target = target_of(ops)
    if op.split(".")[0] not in COND or target is None or target <= addr:
        return False
    end = safe_run(body, index + 1, target)
    if end is not None:
        return end > index + 1
    k = index + 1
    while k < len(body) and body[k][0] < target and body[k][1] != "j":
        k += 1
    if k - index - 1 > 3 or k + 1 >= len(body) or body[k][1] != "j" or body[k + 1][0] != target:
        return False
    if safe_run(body, index + 1, body[k][0]) is None:
        return False
    rejoin = target_of(body[k][2])
    if rejoin is None or rejoin <= target:
        return False
    end = safe_run(body, k + 1, rejoin)
    return end is not None and end > k + 1


def check(image, roots=ROOTS, checked=CHECKED, pinned=PINNED, public=PUBLIC, strict=STRICT, out=print):
    """Returns (passed, number of reachable functions), printing failures through `out`."""
    ok = True
    root_addrs = []
    for r in roots:
        found = image.find(r)
        if not found:
            ok = False
            out(f"FAIL {r}: root not found (renamed? update ROOTS)")
        root_addrs.extend(found)
    reach = image.reachable(root_addrs)

    for name in checked:
        if not any(f in reach for f in image.find(name)):
            ok = False
            out(f"FAIL {name}: not reachable from ROOTS (renamed or inlined? update CHECKED)")

    found = [[] for _ in public]
    for f in sorted(reach):
        names = image.names[f]
        body = image.body[f]
        pins = [p for n in names for p in pinned.get(n, ())]
        bad, broken = offenders(body, pins)
        for pin, hits in broken:
            ok = False
            out(f"FAIL {image.name(f)}: pinned branch {pin} matched {len(hits)} times, expected 1")
        is_checked = any(n in checked for n in names)
        if not is_checked and not any(strict.fullmatch(n) for n in names):
            index = {x[0]: i for i, x in enumerate(body)}
            bad = [l for l in bad if is_diamond(body, index[int(l.split(":", 1)[0], 16)])]
        if not bad:
            continue
        entry = None if is_checked else next(
            (k for k, (pat, _, _) in enumerate(public) if any(re.fullmatch(pat, n) for n in names)), None)
        if entry is not None:
            found[entry].append((f, bad))
            continue
        ok = False
        kind = "CHECKED" if is_checked else "reachable from ROOTS, not in PUBLIC"
        out(f"FAIL {image.name(f)} ({kind}): {len(bad)} data-dependent branch(es)")
        for line in bad[:20]:
            out(f"    {line}")
        if len(bad) > 20:
            out(f"    ... {len(bad) - 20} more")

    for (pat, want, _), hits in zip(public, found):
        got = sum(len(b) for _, b in hits)
        if got == want:
            continue
        ok = False
        if not hits:
            out(f"FAIL PUBLIC {pat!r}: matches no reachable function that branches; remove it")
            continue
        out(f"FAIL PUBLIC {pat!r}: {got} branch(es), {want} allowed; check that they are all on "
            "public data, then update the count")
        for f, b in hits:
            out(f"  {image.name(f)}: {len(b)}")
            for line in b[:5]:
                out(f"    {line}")
    return ok, len(reach)


def tool(prefix, name):
    exe = prefix + name
    return shutil.which(exe) or exe


def dump(archive, prefix):
    run = lambda *a: subprocess.run(a, check=True, capture_output=True, text=True, timeout=TIMEOUT).stdout
    exports = sorted({l.split()[-1] for l in run(tool(prefix, "nm"), "-g", "--defined-only", archive).splitlines()
                      if re.search(r" T ftr_\w+$", l)})
    with tempfile.TemporaryDirectory() as tmp:
        elf = os.path.join(tmp, "linked.elf")
        args = [tool(prefix, "ld"), "--gc-sections", "--unresolved-symbols=ignore-all", "-e", "ftr_init"]
        for e in exports:
            args += ["-u", e]
        run(*args, "-o", elf, archive)
        return (run(tool(prefix, "objdump"), "-d", "-C", elf),
                run(tool(prefix, "nm"), "-S", "-C", "--defined-only", elf),
                run(tool(prefix, "objdump"), "-s", elf))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("archive", nargs="?", help="path to libfrost_tr.a (Xtensa)")
    ap.add_argument("--prefix", default="xtensa-esp32s3-elf-", help="binutils prefix")
    ap.add_argument("--from-dump", nargs=3, metavar=("OBJDUMP_D", "NM_S", "OBJDUMP_S"),
                    help="check saved `objdump -d -C`, `nm -S -C` and `objdump -s` output of a linked image")
    args = ap.parse_args()

    if args.from_dump:
        texts = []
        for p in args.from_dump:
            with open(p, encoding="utf-8", errors="replace") as f:
                texts.append(f.read())
    elif args.archive:
        texts = dump(args.archive, args.prefix)
    else:
        ap.error("give the archive or --from-dump")
    ok, n = check(Image(*texts))
    if not ok:
        print("check-ct-branches: secret-dependent branches in libfrost_tr.a; see components/frost_tr/rust/vendor/README.md")
        return 1
    print(f"check-ct-branches: OK ({n} functions reachable from {len(ROOTS)} exports, "
          f"{len(CHECKED)} of them CHECKED; other branches are in PUBLIC)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
