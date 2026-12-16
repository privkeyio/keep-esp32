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
     land outside the reviewed patch. vendor/ holds only regular files and
     directories (no symlinks), and no .cargo/config(.toml) between the crate
     and the repository root can redirect the build to other sources.
  4. No RustSec advisory affects the pinned versions except those in
     ACCEPTED, read from a fresh clone of the advisory database (or
     --advisory-db DIR). The scheduled Dependency Pins workflow runs this too,
     so a new advisory surfaces without a code change.

Needs network access to static.crates.io and github.com. Stdlib only. Run as

    python3 -I scripts/check-vendored-crates.py [components/frost_tr/rust] [--advisory-db DIR]
"""

import argparse
import hashlib
import os
import re
import stat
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
TIMEOUT = 300
ADVISORY_DB = "https://github.com/rustsec/advisory-db.git"

# Advisories assessed and accepted for the pinned versions; see vendor/README.md.
ACCEPTED = {
    # Timing variability in crypto-bigint's subtraction, zero counting,
    # division, Montgomery multiplication, UintRef and BoxedMontyForm. The
    # subtraction and zero tests that frost_tr reaches are what
    # branch-free-carry.patch rewrites (held by check-ct-branches.py); the
    # rest is not reachable from the ftr_* exports.
    "RUSTSEC-2026-0387": "crypto-bigint",
}

WHAT_TO_DO = """\
The vendored crypto-bigint/k256 are not the reviewed ones. cargo-deny cannot
see path crates, so nothing else will flag this. If the change is intentional:
  1. Re-review branch-free-carry.patch against the new upstream source and
     regenerate the vendored trees from it (vendor/README.md).
  2. Rebuild libfrost_tr.a and run scripts/check-ct-branches.py on it.
  3. Re-assess the RustSec advisories for the new versions, and update
     ACCEPTED (RUSTSEC-2026-0387 was accepted for crypto-bigint 0.5.5 only).
     A new advisory against the pinned versions needs the same assessment.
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

    for top, dirs, files in os.walk(vendor):
        for entry in dirs + files:
            path = os.path.join(top, entry)
            mode = os.lstat(path).st_mode
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                errors.append(f"vendor/{os.path.relpath(path, vendor)}: not a regular file or directory "
                              "(symlink, device or fifo)")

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


def check_cargo_config(rust_dir, errors):
    """Cargo reads .cargo/config(.toml) from the working directory and every
    parent; a `paths` override or [patch] there would swap the vendored
    sources without touching Cargo.toml or Cargo.lock. The builds run cargo
    from the crate or the repository root, so none may sit in between."""
    d = os.path.abspath(rust_dir)
    while True:
        for name in ("config", "config.toml"):
            path = os.path.join(d, ".cargo", name)
            if os.path.lexists(path):
                errors.append(f"{path}: cargo configuration in the source tree; it can override "
                              "where the vendored crates come from")
        if os.path.lexists(os.path.join(d, ".git")) or os.path.dirname(d) == d:
            return
        d = os.path.dirname(d)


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
            capture_output=True, text=True, timeout=TIMEOUT)
        if r.returncode != 0:
            errors.append(f"vendor/{PATCH} does not apply cleanly to upstream:\n"
                          + (r.stdout + r.stderr).rstrip())
            return

        for name, (version, _) in PINNED.items():
            d = f"{name}-{version}"
            r = subprocess.run(["diff", "-r", "--no-dereference", os.path.join(tree, d), os.path.join(vendor, d)],
                               capture_output=True, text=True, timeout=TIMEOUT)
            if r.returncode != 0:
                out = (r.stdout + r.stderr).replace(tree + "/", "upstream+patch/")
                lines = out.rstrip().splitlines()
                if len(lines) > 40:
                    lines = lines[:40] + [f"... ({len(lines) - 40} more lines)"]
                errors.append(f"vendor/{d} differs from upstream + {PATCH}:\n" + "\n".join(lines))


def parse_version(text):
    m = re.fullmatch(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?", text.strip())
    if not m:
        raise ValueError(f"bad version {text!r}")
    parts = [int(x) if x is not None else None for x in m.groups()[:3]]
    return parts, m.group(4)


def key(parts, pre):
    # A pre-release sorts before its release; compares numeric parts only
    # otherwise, which is enough for the plain versions pinned here.
    return tuple(p or 0 for p in parts) + ((0, pre) if pre else (1, ""),)


def matches(version, requirement):
    """Cargo semver requirement (as RustSec writes them) against `version`,
    with Cargo's meaning for partial versions (`>0.5` is `>=0.6.0`,
    `<=0.5` is `<0.6.0`, `=0.5` and `~0.5` are `>=0.5.0, <0.6.0`)."""
    v = key(*parse_version(version))
    for comparator in requirement.split(","):
        m = re.fullmatch(r"\s*(>=|<=|>|<|=|\^|~)?\s*(\S+)\s*", comparator)
        if not m:
            raise ValueError(f"bad requirement {requirement!r}")
        op = m.group(1) or "^"
        parts, pre = parse_version(m.group(2))
        major, minor, patch = parts
        low = key(parts, pre)
        # The first version past everything X.* matches, for a partial X.
        past = [major + 1, 0, 0] if minor is None else [major, minor + 1, 0] if patch is None else None
        if op == ">=":
            ok = v >= low
        elif op == "<":
            ok = v < low
        elif op == ">":
            ok = v >= key(past, None) if past else v > low
        elif op == "<=":
            ok = v < key(past, "0") if past else v <= low
        elif op == "=":
            ok = low <= v < key(past, "0") if past else v == low
        else:
            if op == "~":
                bump = past or [major, minor + 1, 0]
            elif minor is None or major > 0:
                bump = [major + 1, 0, 0]
            elif patch is None or minor > 0:
                bump = [0, minor + 1, 0]
            else:
                bump = [0, 0, patch + 1]
            ok = low <= v < key(bump, "0")
        if not ok:
            return False
    return True


def advisories(db, name, errors):
    """Yields (id, front matter) for each advisory of crate `name` in `db`."""
    if not os.path.isdir(os.path.join(db, "crates")):
        errors.append(f"{db}: not a RustSec advisory database (no crates/)")
        return
    folder = os.path.join(db, "crates", name)
    if not os.path.isdir(folder):
        return
    for entry in sorted(os.listdir(folder)):
        if not entry.endswith(".md"):
            continue
        path = os.path.join(folder, entry)
        with open(path, encoding="utf-8") as f:
            m = re.match(r"\s*```toml\n(.*?)\n```", f.read(), re.S)
        if not m:
            errors.append(f"{path}: no TOML front matter; assess it by hand")
            continue
        try:
            meta = tomllib.loads(m.group(1))
        except tomllib.TOMLDecodeError as e:
            errors.append(f"{path}: cannot parse front matter ({e}); assess it by hand")
            continue
        yield meta.get("advisory", {}).get("id", entry[:-3]), meta


def check_advisories(db, errors):
    for name, (version, _) in PINNED.items():
        for adv_id, meta in advisories(db, name, errors):
            adv = meta.get("advisory", {})
            if adv.get("withdrawn"):
                continue
            versions = meta.get("versions", {})
            try:
                safe = any(matches(version, r) for r in
                           versions.get("patched", []) + versions.get("unaffected", []))
            except ValueError as e:
                errors.append(f"{adv_id} ({name}): {e}; assess it by hand")
                continue
            if safe:
                continue
            if ACCEPTED.get(adv_id) == name:
                continue
            errors.append(f"{adv_id}: {name} {version} is affected ({adv.get('title') or adv.get('url', '')}); "
                          "assess it and fix, or add it to ACCEPTED with the reason")


def fetch_advisory_db(dest, errors):
    try:
        r = subprocess.run(["git", "clone", "--quiet", "--depth", "1", ADVISORY_DB, dest],
                           capture_output=True, text=True, timeout=TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as e:
        errors.append(f"{ADVISORY_DB}: clone failed ({e}); this check needs network access")
        return False
    if r.returncode != 0:
        errors.append(f"{ADVISORY_DB}: clone failed: {(r.stdout + r.stderr).strip()}")
        return False
    return True


def main():
    default = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "components", "frost_tr", "rust")
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("rust_dir", nargs="?", default=default, help="components/frost_tr/rust")
    ap.add_argument("--advisory-db", help="a RustSec advisory-db checkout (default: clone it)")
    args = ap.parse_args()
    rust_dir = os.path.abspath(args.rust_dir)
    vendor = os.path.join(rust_dir, "vendor")

    errors = []
    check_vendor_dir(vendor, errors)
    check_manifest(rust_dir, errors)
    check_cargo_config(rust_dir, errors)
    check_lock(rust_dir, errors)
    if all(os.path.isdir(os.path.join(vendor, f"{n}-{v}")) for n, (v, _) in PINNED.items()):
        check_upstream(vendor, errors)
    if args.advisory_db:
        check_advisories(args.advisory_db, errors)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "advisory-db")
            if fetch_advisory_db(db, errors):
                check_advisories(db, errors)

    if errors:
        for e in errors:
            print(f"FAIL: {e}")
        print()
        print(WHAT_TO_DO)
        return 1
    print("OK: vendored " + ", ".join(f"{n} {v}" for n, (v, _) in PINNED.items())
          + " match crates.io + branch-free-carry.patch, are the only copies resolved, and have no"
          " advisory beyond " + ", ".join(sorted(ACCEPTED)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
