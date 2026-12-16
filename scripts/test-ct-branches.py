#!/usr/bin/env python3
# SPDX-FileCopyrightText: © 2026 PrivKey LLC
# SPDX-License-Identifier: MIT
"""Self-test for check-ct-branches.py, on small fixture disassemblies.

Builds `objdump -d`, `nm -S` and `objdump -s` text for a toy image (a root
that calls one arithmetic function and one glue function through l32r
literals), injects one defect per case, and requires the guard to fail and
name it, or to pass. No Xtensa toolchain needed. Run as

    python3 -I scripts/test-ct-branches.py
"""

import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("ctb", os.path.join(HERE, "check-ct-branches.py"))
ctb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ctb)

BASE = 0x400100
POOL = 0x400000


def image(funcs, annotate=True):
    """funcs: [(name, [(label, op, operands)])]. Operands may name labels as
    {label} and functions as {@name} (for l32r: a literal holding its address).
    Every instruction is 3 bytes; functions are 0x100 apart."""
    addr, labels, starts = {}, {}, {}
    for k, (name, body) in enumerate(funcs):
        starts[name] = BASE + 0x100 * k
        for i, (label, _, _) in enumerate(body):
            if label:
                labels[label] = starts[name] + 3 * i
    pool, dis, nm = {}, [], []
    for name, body in funcs:
        a = starts[name]
        dis.append(f"\n{a:08x} <{name}>:")
        nm.append(f"{a:08x} {3 * len(body):08x} T {name}")
        for i, (_, op, ops) in enumerate(body):
            here = a + 3 * i

            def sub(m):
                key = m.group(1)
                if key.startswith("@"):
                    fn = key[1:]
                    if fn not in pool:
                        pool[fn] = POOL + 4 * len(pool)
                    lit = pool[fn]
                    target = starts.get(fn, 0xdead00)
                    note = f" ({target:x} <{fn}>)" if annotate else ""
                    return f"{lit:x} <{name}-0x{here - lit:x}>{note}"
                return f"{labels[key]:x} <{name}+0x{labels[key] - a:x}>"

            ops = re.sub(r"\{(@[^}]+|\w+)\}", sub, ops)
            dis.append(f"  {here:x}:\t000000        \t{op}" + (f"\t{ops}" if ops else ""))
    words = []
    for fn, lit in sorted(pool.items(), key=lambda x: x[1]):
        v = starts.get(fn, 0xdead00)
        words.append((lit, v.to_bytes(4, "little").hex()))
    hexdump = ["Contents of section .text:"]
    for i in range(0, len(words), 4):
        chunk = words[i:i + 4]
        hexdump.append(f" {chunk[0][0]:06x} " + " ".join(w for _, w in chunk) + "  ................")
    return ctb.Image("\n".join(dis), "\n".join(nm), "\n".join(hexdump))


ROOT = ("root", [
    (None, "entry", "a1, 32"),
    (None, "l32r", "a8, {@arith}"),
    (None, "callx8", "a8"),
    (None, "l32r", "a8, {@glue}"),
    (None, "callx8", "a8"),
    (None, "retw.n", ""),
])

LOOP = [
    (None, "entry", "a1, 32"),
    (None, "movi.n", "a7, 0"),
    ("top", "add.n", "a9, a9, a2"),
    (None, "addi.n", "a7, a7, 1"),
    (None, "bnei", "a7, 32, {top}"),
    (None, "retw.n", ""),
]

GLUE = [
    (None, "entry", "a1, 32"),
    (None, "retw.n", ""),
]

DIAMOND = [
    (None, "entry", "a1, 32"),
    (None, "movi.n", "a8, 0"),
    (None, "bltu", "a3, a2, {skip}"),
    (None, "movi.n", "a8, 1"),
    ("skip", "or", "a2, a8, a8"),
    (None, "retw.n", ""),
]


TWO_SIDED = [
    (None, "entry", "a1, 32"),
    (None, "bltu", "a3, a2, {one}"),
    (None, "movi.n", "a8, 0"),
    (None, "j", "{join}"),
    ("one", "movi.n", "a8, 1"),
    ("join", "or", "a2, a8, a8"),
    (None, "retw.n", ""),
]


def run(funcs, checked=("arith",), pinned=None, public=(), annotate=True, strict=ctb.STRICT.pattern):
    out = []
    ok, _ = ctb.check(image(funcs, annotate), roots=["root"], checked=list(checked),
                      pinned=pinned or {}, public=list(public),
                      strict=re.compile(r"arith.*|" + strict), out=out.append)
    return ok, "\n".join(out)


fails = 0


def expect(desc, want_ok, result, pattern=""):
    global fails
    ok, out = result
    if ok == want_ok and (want_ok or pattern in out):
        print(f"  ok: {desc}")
        return
    fails += 1
    print(f"  FAIL: {desc}: expected {'pass' if want_ok else 'a failure naming ' + repr(pattern)}, got:")
    print("    " + (out or "(pass)").replace("\n", "\n    "))


print("check-ct-branches self-test")

expect("counted loop passes", True, run([ROOT, ("arith", LOOP), ("glue", GLUE)]))

expect("literal read from the hex dump when objdump does not annotate it", True,
       run([ROOT, ("arith", LOOP), ("glue", GLUE)], annotate=False))

expect("forward bltu diamond in arithmetic fails", False,
       run([ROOT, ("arith", DIAMOND), ("glue", GLUE)]), "arith (CHECKED)")

expect("diamond found through the hex dump fails", False,
       run([ROOT, ("arith", DIAMOND), ("glue", GLUE)], annotate=False), "arith (CHECKED)")

expect("missing CHECKED function fails", False,
       run([ROOT, ("arith_renamed", LOOP), ("glue", GLUE)]), "arith: not reachable")

expect("missing root fails", False,
       run([("not_root", ROOT[1]), ("arith", LOOP), ("glue", GLUE)]), "root: root not found")

expect("backward branch on a register the loop does not step fails", False,
       run([ROOT, ("arith", [x if x[1] != "bnei" else (None, "bnez", "a9, {top}") for x in LOOP]),
            ("glue", GLUE)]), "bnez")

expect("backward compare whose register is copied, not stepped in place, fails", False,
       run([ROOT, ("arith", [x if x[1] != "addi.n" else (None, "addi.n", "a7, a6, 1") for x in LOOP]),
            ("glue", GLUE)]), "bnei")

PIN = {"arith": [("beqz", r"a4", "entry")]}
PINNED_BODY = [
    (None, "entry", "a1, 32"),
    (None, "beqz", "a4, {out}"),
    (None, "movi.n", "a2, 1"),
    ("out", "retw.n", ""),
]
expect("pinned entry branch passes", True,
       run([ROOT, ("arith", PINNED_BODY), ("glue", GLUE)], pinned=PIN))

expect("a different register in the pinned branch's place fails", False,
       run([ROOT, ("arith", [x if x[1] != "beqz" else (None, "beqz", "a5, {out}") for x in PINNED_BODY]),
            ("glue", GLUE)], pinned=PIN), "matched 0 times")

expect("the pinned branch away from function entry fails", False,
       run([ROOT, ("arith", [PINNED_BODY[0], (None, "movi.n", "a3, 0"), (None, "movi.n", "a3, 0"),
                             (None, "movi.n", "a3, 0")] + PINNED_BODY[1:]), ("glue", GLUE)], pinned=PIN),
       "matched 0 times")

expect("a second branch beside the pinned one fails", False,
       run([ROOT, ("arith", [PINNED_BODY[0], PINNED_BODY[1], (None, "beqz", "a4, {out}")] + PINNED_BODY[2:]),
            ("glue", GLUE)], pinned=PIN), "matched 2 times")

PIN_LOOP = {"arith": [("bne", r"a\d+, a\d+", "loop")]}
REG_LOOP = [
    (None, "entry", "a1, 32"),
    ("top", "add.n", "a9, a9, a2"),
    (None, "addi.n", "a7, a7, 1"),
    (None, "bne", "a7, a3, {top}"),
    (None, "retw.n", ""),
]
expect("pinned register-bound loop passes", True,
       run([ROOT, ("arith", REG_LOOP), ("glue", GLUE)], pinned=PIN_LOOP))
expect("pinned loop whose bound changes inside the loop fails", False,
       run([ROOT, ("arith", REG_LOOP[:2] + [(None, "add.n", "a3, a3, a9")] + REG_LOOP[2:]), ("glue", GLUE)],
           pinned=PIN_LOOP), "matched 0 times")
expect("pinned loop whose bound a call clobbers fails", False,
       run([ROOT, ("arith", [x if x[1] != "bne" else (None, "bne", "a7, a10, {top}") for x in REG_LOOP[:2]]
                   + [(None, "callx8", "a8")] + [x if x[1] != "bne" else (None, "bne", "a7, a10, {top}")
                                                  for x in REG_LOOP[2:]]), ("glue", GLUE)],
           pinned=PIN_LOOP), "matched 0 times")

expect("diamond in reachable glue not in PUBLIC fails", False,
       run([ROOT, ("arith", LOOP), ("glue", DIAMOND)]), "glue (reachable from ROOTS, not in PUBLIC)")
expect("two-sided select (branch, movi, j, movi) in glue not in PUBLIC fails", False,
       run([ROOT, ("arith", LOOP), ("glue", TWO_SIDED)]), "glue (reachable from ROOTS, not in PUBLIC)")
expect("two-sided select with an exact PUBLIC count passes", True,
       run([ROOT, ("arith", LOOP), ("glue", TWO_SIDED)], public=[("glue", 1, "test")]))
expect("a jump to a far block is control flow, not a select", True,
       run([ROOT, ("arith", LOOP), ("glue", TWO_SIDED[:4] + [("one", "l32r", "a8, {@arith}"),
                                                              (None, "callx8", "a8")] + TWO_SIDED[5:])]))
U8_CT_EQ = "<u8 as subtle::ConstantTimeEq>::ct_eq"
expect("out-of-line subtle impl on a foreign type is held to the arithmetic rule", False,
       run([("root", [x if "glue" not in x[2] else (None, "l32r", "a8, {@" + U8_CT_EQ + "}") for x in ROOT[1]]),
            ("arith", LOOP), (U8_CT_EQ, [(None, "entry", "a1, 32"), (None, "beqz", "a2, {r}"),
                                         (None, "l32r", "a8, {@arith}"), (None, "callx8", "a8"),
                                         ("r", "retw.n", "")])]), U8_CT_EQ + " (reachable")
expect("diamond in glue with an exact PUBLIC count passes", True,
       run([ROOT, ("arith", LOOP), ("glue", DIAMOND)], public=[("glue", 1, "test")]))
expect("PUBLIC count that no longer matches fails", False,
       run([ROOT, ("arith", LOOP), ("glue", DIAMOND)], public=[("glue", 2, "test")]), "1 branch(es), 2 allowed")
expect("stale PUBLIC entry fails", False,
       run([ROOT, ("arith", LOOP), ("glue", GLUE)], public=[("glue", 1, "test")]), "matches no reachable")
expect("CHECKED function is never allowlisted", False,
       run([ROOT, ("arith", DIAMOND), ("glue", GLUE)], public=[("arith", 1, "test")]), "arith (CHECKED)")
expect("control flow in glue that is not a diamond passes", True,
       run([ROOT, ("arith", LOOP), ("glue", [(None, "entry", "a1, 32"), (None, "beqz", "a2, {r}"),
                                              (None, "l32r", "a8, {@arith}"), (None, "callx8", "a8"),
                                              ("r", "retw.n", "")])]))
expect("diamond in an unreachable function is ignored", True,
       run([ROOT, ("arith", LOOP), ("glue", GLUE), ("dead", DIAMOND)]))

if fails:
    print(f"FAIL: {fails} case(s)")
    sys.exit(1)
print("OK: all cases")
