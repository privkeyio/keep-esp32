#!/usr/bin/env python3
# SPDX-FileCopyrightText: © 2026 PrivKey LLC
# SPDX-License-Identifier: MIT
"""Fail unless the vendored crypto-bigint and k256 are exactly what was reviewed.

components/frost_tr/rust/vendor/ holds crypto-bigint 0.5.5 and k256 0.13.4,
patched by branch-free-carry.patch and wired in with [patch.crates-io]. cargo-deny
matches advisories only against registry crates, so it no longer sees these two:
RUSTSEC-2026-0387 against crypto-bigint 0.5.5 was assessed and accepted, and any
later advisory would be missed just the same. This check keeps that acceptance
from silently covering anything else:

  1. vendor/ holds exactly the pinned crate directories, and each one's
     Cargo.toml names the pinned crate and version.
  2. Cargo.toml patches exactly those two crates, from those directories, and
     Cargo.lock resolves each to the single path copy: no other version, no
     registry copy beside it, no [[patch.unused]].
  3. Each vendored tree equals the crates.io .crate (SHA-256 pinned below and
     in vendor/README.md) with branch-free-carry.patch applied, so no edit can
     land outside the reviewed patch.

Needs network access to static.crates.io. Stdlib only. Run as

    python3 -I scripts/check-vendored-crates.py [components/frost_tr/rust]
"""

import hashlib
import os
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request

PINNED = {
    "crypto-bigint": ("0.5.5", "0dc92fb57ca44df6db8059111ab3af99a63d5d0f8375d9972e319a379c6bab76"),
    "k256": ("0.13.4", "f6e3919bbaa2945715f0bb6d3934a173d1e9a59ac23767fbaaef277265a7411b"),
}
OWN_FILES = {"README.md", "branch-free-carry.patch"}
PATCH = "branch-free-carry.patch"

WHAT_TO_DO = """\
The vendored crypto-bigint/k256 are not the reviewed ones. cargo-deny cannot
see path crates, so nothing else will flag this. If the change is intentional:
  1. Re-review branch-free-carry.patch against the new upstream source and
     regenerate the vendored trees from it (vendor/README.md).
  2. Rebuild libfrost_tr.a and run scripts/check-ct-branches.py on it.
  3. Re-assess the RustSec advisories for the new versions by hand
     (RUSTSEC-2026-0387 was accepted for crypto-bigint 0.5.5 only).
  4. Update PINNED in scripts/check-vendored-crates.py and the README table."""


def load_toml(path, errors):
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        errors.append(f"{path}: cannot read: {e}")
        return None


def check_vendor_dir(vendor, errors):
    expected = OWN_FILES | {f"{n}-{v}" for n, (v, _) in PINNED.items()}
    try:
        present = set(os.listdir(vendor))
    except OSError as e:
        errors.append(f"{vendor}: cannot list: {e}")
        return
    for extra in sorted(present - expected):
        errors.append(f"vendor/{extra}: not a pinned vendored crate (only "
                      + ", ".join(f"{n}-{v}" for n, (v, _) in PINNED.items()) + ")")
    for missing in sorted(expected - present):
        errors.append(f"vendor/{missing}: missing")

    for name, (version, _) in PINNED.items():
        path = os.path.join(vendor, f"{name}-{version}", "Cargo.toml")
        if not os.path.exists(path):
            continue
        pkg = (load_toml(path, errors) or {}).get("package", {})
        if pkg.get("name") != name or pkg.get("version") != version:
            errors.append(f"vendor/{name}-{version}/Cargo.toml: declares "
                          f"{pkg.get('name')} {pkg.get('version')}, expected {name} {version}")

    readme = os.path.join(vendor, "README.md")
    try:
        with open(readme, encoding="utf-8") as f:
            text = f.read()
    except OSError:
        text = ""
    for name, (version, sha) in PINNED.items():
        if sha not in text:
            errors.append(f"vendor/README.md: does not record {name} {version} SHA-256 {sha}")


def check_manifest(rust_dir, errors):
    manifest = load_toml(os.path.join(rust_dir, "Cargo.toml"), errors)
    if manifest is None:
        return
    patches = manifest.get("patch", {})
    want = {n: {"path": f"vendor/{n}-{v}"} for n, (v, _) in PINNED.items()}
    if set(patches) != {"crates-io"} or patches["crates-io"] != want:
        errors.append(f"Cargo.toml: [patch] must be exactly [patch.crates-io] {want}, found {patches}")


def check_lock(rust_dir, errors):
    lock = load_toml(os.path.join(rust_dir, "Cargo.lock"), errors)
    if lock is None:
        return
    unused = lock.get("patch", {}).get("unused", [])
    for p in unused:
        errors.append(f"Cargo.lock: [[patch.unused]] {p.get('name')} {p.get('version')}: "
                      "the vendored copy is not what gets built")
    for name, (version, _) in PINNED.items():
        entries = [p for p in lock.get("package", []) if p.get("name") == name]
        if not entries:
            errors.append(f"Cargo.lock: no {name} package")
        for p in entries:
            where = p.get("source", "path")
            if p.get("version") != version or "source" in p or "checksum" in p:
                errors.append(f"Cargo.lock: {name} {p.get('version')} from {where}; only the "
                              f"vendored path copy of {name} {version} is allowed")


def fetch_crate(name, version, sha, dest, errors):
    url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    try:
        with urllib.request.urlopen(url, timeout=60) as r:
            data = r.read()
    except OSError as e:
        errors.append(f"{url}: download failed ({e}); this check needs network access")
        return None
    got = hashlib.sha256(data).hexdigest()
    if got != sha:
        errors.append(f"{url}: SHA-256 {got}, expected {sha}")
        return None
    path = os.path.join(dest, f"{name}-{version}.crate")
    with open(path, "wb") as f:
        f.write(data)
    return path


def check_upstream(vendor, errors):
    with tempfile.TemporaryDirectory() as tmp:
        dl = os.path.join(tmp, "dl")
        tree = os.path.join(tmp, "tree")
        os.mkdir(dl)
        os.mkdir(tree)
        for name, (version, sha) in PINNED.items():
            crate = fetch_crate(name, version, sha, dl, errors)
            if crate is None:
                return
            top = f"{name}-{version}"
            with tarfile.open(crate, "r:gz") as tf:
                bad = [m.name for m in tf.getmembers()
                       if m.name != top and not m.name.startswith(top + "/")]
                if bad:
                    errors.append(f"{name}-{version}.crate: entries outside {top}/: {bad[:5]}")
                    return
                tf.extractall(tree, filter="data")

        r = subprocess.run(
            ["patch", "-p1", "--batch", "--forward", "--fuzz=0", "--no-backup-if-mismatch",
             "-d", tree, "-i", os.path.abspath(os.path.join(vendor, PATCH))],
            capture_output=True, text=True)
        if r.returncode != 0:
            errors.append(f"vendor/{PATCH} does not apply cleanly to upstream:\n"
                          + (r.stdout + r.stderr).rstrip())
            return

        for name, (version, _) in PINNED.items():
            d = f"{name}-{version}"
            r = subprocess.run(["diff", "-r", os.path.join(tree, d), os.path.join(vendor, d)],
                               capture_output=True, text=True)
            if r.returncode != 0:
                out = (r.stdout + r.stderr).replace(tree + "/", "upstream+patch/")
                lines = out.rstrip().splitlines()
                if len(lines) > 40:
                    lines = lines[:40] + [f"... ({len(lines) - 40} more lines)"]
                errors.append(f"vendor/{d} differs from upstream + {PATCH}:\n" + "\n".join(lines))


def main():
    if len(sys.argv) > 2:
        print(f"usage: {sys.argv[0]} [RUST_DIR]", file=sys.stderr)
        return 2
    default = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "components", "frost_tr", "rust")
    rust_dir = os.path.abspath(sys.argv[1] if len(sys.argv) == 2 else default)
    vendor = os.path.join(rust_dir, "vendor")

    errors = []
    check_vendor_dir(vendor, errors)
    check_manifest(rust_dir, errors)
    check_lock(rust_dir, errors)
    if all(os.path.isdir(os.path.join(vendor, f"{n}-{v}")) for n, (v, _) in PINNED.items()):
        check_upstream(vendor, errors)

    if errors:
        for e in errors:
            print(f"FAIL: {e}")
        print()
        print(WHAT_TO_DO)
        return 1
    print("OK: vendored " + ", ".join(f"{n} {v}" for n, (v, _) in PINNED.items())
          + " match crates.io + branch-free-carry.patch and are the only copies resolved")
    return 0


if __name__ == "__main__":
    sys.exit(main())
