// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! FROST(secp256k1, SHA-256, Taproot) for keep-esp32: the Zcash Foundation's
//! `frost-secp256k1-tr` (the implementation the keep host uses) behind a C
//! interface. See `include/frost_tr.h`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod bip32;
mod glue;
mod kfp;
mod rng;
mod selftest;
mod signer;
#[rustfmt::skip]
mod vectors;

/// Registers the firmware's health-checked RNG. Must be called once at boot,
/// before any other `ftr_` function. Returns 0, or -1 if an RNG was already
/// registered (the first registration stays in force).
///
/// # Safety
/// `fill` and `healthy` must stay valid for the life of the program.
#[no_mangle]
pub unsafe extern "C" fn ftr_init(fill: Option<rng::FillFn>, healthy: Option<rng::HealthyFn>) -> i32 {
    match (fill, healthy) {
        (Some(f), Some(h)) if rng::register(f, h) => 0,
        _ => -1,
    }
}

/// Runs the boot self-test: heap alignment, the ZF test vectors byte for byte,
/// and that the firmware RNG is registered and healthy. Returns 0 on success or the code of
/// the first failed check (see `selftest.rs`).
#[no_mangle]
pub extern "C" fn ftr_selftest() -> i32 {
    selftest::run()
}

/// What `ftr_key_package_import` reports about a valid key package.
#[repr(C)]
pub struct FtrKeyInfo {
    pub index: u16,
    pub min_signers: u16,
    pub verifying_share: [u8; 33],
    pub group_key: [u8; 33],
}

unsafe fn slice<'a>(p: *const u8, len: usize) -> Option<&'a [u8]> {
    (!p.is_null()).then(|| core::slice::from_raw_parts(p, len))
}

fn status(r: Result<(), i32>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// Parses and validates a frost-core `KeyPackage` (see `signer::load`).
///
/// # Safety
/// `kp` must point to `kp_len` readable bytes and `out` to a writable
/// `FtrKeyInfo`.
#[no_mangle]
pub unsafe extern "C" fn ftr_key_package_import(kp: *const u8, kp_len: usize, out: *mut FtrKeyInfo) -> i32 {
    let (Some(kp), false) = (slice(kp, kp_len), out.is_null()) else {
        return signer::E_NULL;
    };
    status(signer::import(kp).map(|info| {
        *out = FtrKeyInfo {
            index: info.index,
            min_signers: info.min_signers,
            verifying_share: info.verifying_share,
            group_key: info.group_key,
        };
    }))
}

/// Rebuilds a key package from a share stored before protocol 2 (see
/// `signer::from_legacy`), writing it to `out_kp` and its length and the
/// group's participant count to `out_len` and `out_participants`.
///
/// # Safety
/// `legacy` must point to `legacy_len` readable bytes; `out_kp` to a writable
/// `FTR_KEY_PACKAGE_MAX`-byte buffer; the other outputs must be writable.
#[no_mangle]
pub unsafe extern "C" fn ftr_key_package_from_legacy(
    legacy: *const u8,
    legacy_len: usize,
    out_kp: *mut [u8; signer::KEY_PACKAGE_MAX],
    out_len: *mut usize,
    out_participants: *mut u16,
) -> i32 {
    let (Some(legacy), Some(kp), false, false) =
        (slice(legacy, legacy_len), out_kp.as_mut(), out_len.is_null(), out_participants.is_null())
    else {
        return signer::E_NULL;
    };
    status(signer::from_legacy(legacy, kp).map(|(len, participants)| {
        *out_len = len;
        *out_participants = participants;
    }))
}

/// Draws fresh signing nonces for the key package and returns them with
/// their commitments. The nonces must stay in RAM and be passed to exactly
/// one `ftr_sign`.
///
/// # Safety
/// `kp` must point to `kp_len` readable bytes; the outputs to writable
/// buffers of their stated sizes.
#[no_mangle]
pub unsafe extern "C" fn ftr_commit(
    kp: *const u8,
    kp_len: usize,
    out_nonces: *mut [u8; signer::NONCES_LEN],
    out_commitments: *mut [u8; signer::COMMITMENTS_LEN],
) -> i32 {
    let (Some(kp), Some(nonces), Some(commitments)) = (slice(kp, kp_len), out_nonces.as_mut(), out_commitments.as_mut()) else {
        return signer::E_NULL;
    };
    status(signer::commit(kp, nonces, commitments))
}

/// Signs `signing_package` with the nonces from `ftr_commit`. Refuses unless
/// the package's message is `expected_message`. With a non-empty `path`, signs
/// under the BIP-32 child key keep derives for it; with `taproot`, then under
/// the BIP-341 output key committing to `merkle_root` (no script tree when
/// null). A `merkle_root` without `taproot` is refused. `nonces` is zeroed on
/// every path, success or failure.
///
/// # Safety
/// `kp` and `signing_package` must point to readable buffers of the given
/// lengths, `path` to `path_len` indexes (or be null with `path_len` 0),
/// `merkle_root` to 32 bytes or be null; the fixed-size pointers to buffers of
/// their stated sizes.
#[no_mangle]
pub unsafe extern "C" fn ftr_sign(
    kp: *const u8,
    kp_len: usize,
    nonces: *mut [u8; signer::NONCES_LEN],
    signing_package: *const u8,
    signing_package_len: usize,
    expected_message: *const [u8; signer::MESSAGE_LEN],
    path: *const u32,
    path_len: usize,
    taproot: bool,
    merkle_root: *const [u8; 32],
    out_share: *mut [u8; signer::SIGNATURE_SHARE_LEN],
) -> i32 {
    let Some(nonces) = nonces.as_mut() else {
        return signer::E_NULL;
    };
    if path_len > bip32::MAX_DEPTH {
        glue::wipe(nonces.as_mut_ptr(), signer::NONCES_LEN);
        return signer::E_PATH;
    }
    if !taproot && !merkle_root.is_null() {
        glue::wipe(nonces.as_mut_ptr(), signer::NONCES_LEN);
        return signer::E_TWEAK;
    }
    let taproot = taproot.then(|| merkle_root.as_ref().copied());
    let path: Option<&[u32]> = match (path.is_null(), path_len) {
        (_, 0) => Some(&[]),
        (false, n) => Some(core::slice::from_raw_parts(path, n)),
        _ => None,
    };
    let (Some(kp), Some(sp), Some(msg), Some(share), Some(path)) = (
        slice(kp, kp_len),
        slice(signing_package, signing_package_len),
        expected_message.as_ref(),
        out_share.as_mut(),
        path,
    ) else {
        glue::wipe(nonces.as_mut_ptr(), signer::NONCES_LEN);
        return signer::E_NULL;
    };
    status(signer::sign(kp, nonces, sp, msg, path, taproot, share))
}

/// Whether two byte ranges share any address: an output must never alias an
/// input passed alongside it.
fn overlaps(a: *const u8, a_len: usize, b: *const u8, b_len: usize) -> bool {
    let (a, b) = (a as usize, b as usize);
    a < b.saturating_add(b_len) && b < a.saturating_add(a_len)
}

fn kfp_key(kp: *const u8, kp_len: usize) -> Result<frost_secp256k1_tr::keys::KeyPackage, i32> {
    signer::load(unsafe { slice(kp, kp_len) }.ok_or(signer::E_NULL)?)
}

/// The x-only KFP v2 transport public key keep derives from this key package.
///
/// # Safety
/// `kp` must point to `kp_len` readable bytes, `out` to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn ftr_kfp_transport_pubkey(kp: *const u8, kp_len: usize, out: *mut [u8; 32]) -> i32 {
    let Some(out) = out.as_mut() else { return signer::E_NULL };
    status(kfp_key(kp, kp_len).and_then(|kp| kfp::transport_pubkey(&kp)).map(|k| *out = k))
}

/// The announce proof binding this key package's transport key at `timestamp`.
///
/// # Safety
/// `kp` must point to `kp_len` readable bytes, `out` to 64 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn ftr_kfp_announce_proof(kp: *const u8, kp_len: usize, timestamp: u64, out: *mut [u8; 64]) -> i32 {
    let Some(out) = out.as_mut() else { return signer::E_NULL };
    let r = kfp_key(kp, kp_len).and_then(|kp| {
        let transport = kfp::transport_pubkey(&kp)?;
        kfp::announce_proof(&kp, &transport, timestamp)
    });
    status(r.map(|sig| *out = sig))
}

/// The rendezvous address keep announces to for member `index` of `group`.
///
/// # Safety
/// `group` must point to 32 readable bytes, `out` to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn ftr_kfp_rendezvous(group: *const [u8; 32], index: u16, out: *mut [u8; 32]) -> i32 {
    let (Some(group), Some(out)) = (group.as_ref(), out.as_mut()) else { return signer::E_NULL };
    status(kfp::rendezvous(group, index).map(|x| *out = x))
}

/// Seals `plaintext` with NIP-44 v2 from this key package's transport key to
/// the x-only `recipient`, writing the base64 payload (not NUL-terminated).
///
/// # Safety
/// The pointers must be valid for the given lengths; `out` for `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn ftr_kfp_seal(
    kp: *const u8,
    kp_len: usize,
    recipient: *const [u8; 32],
    plaintext: *const u8,
    plaintext_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let (Some(recipient), Some(plaintext), Some(out_len)) = (recipient.as_ref(), slice(plaintext, plaintext_len), out_len.as_mut())
    else {
        return signer::E_NULL;
    };
    if out.is_null() || overlaps(plaintext.as_ptr(), plaintext.len(), out, cap) {
        return signer::E_NULL;
    }
    let out = core::slice::from_raw_parts_mut(out, cap);
    status(kfp_key(kp, kp_len).and_then(|kp| kfp::seal(&kp, recipient, plaintext, out)).map(|n| *out_len = n))
}

/// Opens a NIP-44 v2 base64 `payload` the x-only `sender` sealed to this key
/// package's transport key. A payload too large for `cap` is refused before it
/// is decoded, and nothing is written unless the MAC verifies.
///
/// # Safety
/// The pointers must be valid for the given lengths; `out` for `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn ftr_kfp_open(
    kp: *const u8,
    kp_len: usize,
    sender: *const [u8; 32],
    payload: *const u8,
    payload_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let (Some(sender), Some(payload), Some(out_len)) = (sender.as_ref(), slice(payload, payload_len), out_len.as_mut()) else {
        return signer::E_NULL;
    };
    if out.is_null() || overlaps(payload.as_ptr(), payload.len(), out, cap) {
        return signer::E_NULL;
    }
    let out = core::slice::from_raw_parts_mut(out, cap);
    status(kfp_key(kp, kp_len).and_then(|kp| kfp::open(&kp, sender, payload, out)).map(|n| *out_len = n))
}

/// The NIP-01 id of `serialized` (`[0,pubkey,created_at,kind,tags,content]`)
/// and its BIP-340 signature by this key package's transport key. For events
/// the firmware builds itself; never reachable with host-chosen bytes.
///
/// # Safety
/// `kp` and `serialized` must point to readable buffers of the given lengths,
/// `out_id` to 32 and `out_sig` to 64 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn ftr_kfp_sign_event(
    kp: *const u8,
    kp_len: usize,
    serialized: *const u8,
    serialized_len: usize,
    out_id: *mut [u8; 32],
    out_sig: *mut [u8; 64],
) -> i32 {
    let (Some(serialized), Some(out_id), Some(out_sig)) = (slice(serialized, serialized_len), out_id.as_mut(), out_sig.as_mut()) else {
        return signer::E_NULL;
    };
    let r = kfp_key(kp, kp_len).and_then(|kp| kfp::sign_event(&kp, serialized));
    status(r.map(|(id, sig)| {
        *out_id = id;
        *out_sig = sig;
    }))
}

/// keep's salted session id for a request.
///
/// # Safety
/// The pointers must be valid for the given lengths (`salt` may be null when
/// `salt_len` is 0); `out` must point to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn ftr_kfp_session_id(
    message: *const u8,
    message_len: usize,
    participants: *const u16,
    participants_len: usize,
    threshold: u16,
    salt: *const u8,
    salt_len: usize,
    out: *mut [u8; 32],
) -> i32 {
    let message = if message_len == 0 { Some(&[][..]) } else { slice(message, message_len) };
    let salt = if salt_len == 0 { Some(&[][..]) } else { slice(salt, salt_len) };
    if participants_len == 0 || participants_len > usize::from(signer::MAX_SIGNERS) {
        return signer::E_LENGTH;
    }
    if participants.is_null() {
        return signer::E_NULL;
    }
    let (Some(message), Some(salt), Some(out)) = (message, salt, out.as_mut()) else { return signer::E_NULL };
    *out = kfp::session_id(message, core::slice::from_raw_parts(participants, participants_len), threshold, salt);
    0
}

/// 1 when `salt` binds the request's path and taproot tweak (as keep's
/// `salt_binds`), 0 when it does not, or an error code.
///
/// # Safety
/// The pointers must be valid for the given lengths (null when 0);
/// `merkle_root`, when non-null, must point to 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn ftr_kfp_salt_binds(
    salt: *const u8,
    salt_len: usize,
    path: *const u32,
    path_len: usize,
    taproot: bool,
    merkle_root: *const [u8; 32],
) -> i32 {
    let salt = if salt_len == 0 { Some(&[][..]) } else { slice(salt, salt_len) };
    if path_len > bip32::MAX_DEPTH {
        return signer::E_PATH;
    }
    if !taproot && !merkle_root.is_null() {
        return signer::E_TWEAK;
    }
    if path_len > 0 && path.is_null() {
        return signer::E_NULL;
    }
    let Some(salt) = salt else { return signer::E_NULL };
    let path = if path_len == 0 { &[][..] } else { core::slice::from_raw_parts(path, path_len) };
    let taproot = taproot.then(|| merkle_root.as_ref().copied());
    i32::from(kfp::salt_binds(salt, path, taproot))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, MutexGuard};

    use frost_secp256k1_tr as frost;
    use frost::keys::{IdentifierList, KeyPackage, VerifyingShare};
    use frost::{Identifier, SigningPackage};

    /// Tests that touch the process-wide RNG registration run one at a time.
    static RNG_LOCK: Mutex<()> = Mutex::new(());
    static STATE: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

    /// splitmix64: deterministic, test-only bytes behind the registered fill
    /// function, so the code under test draws exactly as on the device.
    unsafe extern "C" fn test_fill(buf: *mut u8, len: usize) -> i32 {
        for i in 0..len {
            let mut z = STATE.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::SeqCst).wrapping_add(0x9E37_79B9_7F4A_7C15);
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *buf.add(i) = (z ^ (z >> 31)) as u8;
        }
        0
    }

    unsafe extern "C" fn test_healthy() -> u32 {
        0xAAAA_AAAA
    }

    fn with_rng() -> MutexGuard<'static, ()> {
        let g = RNG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !rng::registered() {
            unsafe { assert_eq!(ftr_init(Some(test_fill), Some(test_healthy)), 0) };
        }
        g
    }

    #[test]
    fn vectors_match_byte_for_byte() {
        assert_eq!(selftest::vectors(), selftest::OK);
    }

    #[test]
    fn rng_registers_once() {
        let _g = RNG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        rng::reset();
        assert_eq!(selftest::rng_registered(), selftest::E_RNG_UNREGISTERED);
        unsafe {
            assert_eq!(ftr_init(None, Some(test_healthy)), -1);
            assert_eq!(ftr_init(Some(test_fill), None), -1);
            assert_eq!(ftr_init(Some(test_fill), Some(test_healthy)), 0);
            assert_eq!(ftr_init(Some(test_fill), Some(test_healthy)), -1);
        }
        assert_eq!(selftest::rng_registered(), selftest::OK);
        assert_eq!(ftr_selftest(), selftest::OK);
    }

    #[test]
    fn freed_blocks_are_wiped() {
        use core::alloc::{GlobalAlloc, Layout};
        let layout = Layout::from_size_align(64, 16).unwrap();
        unsafe {
            let p = glue::WipingAlloc.alloc(layout);
            assert_eq!(p as usize % 16, 0);
            core::ptr::write_bytes(p, 0xA5, 64);
            glue::wipe(p, 64);
            assert!((0..64).all(|i| *p.add(i) == 0));
            core::ptr::write_bytes(p, 0xA5, 64);
            glue::WipingAlloc.dealloc(p, layout);
        }
    }

    #[test]
    fn aligned_allocations_are_aligned() {
        assert_eq!(selftest::alignment(), selftest::OK);
    }

    struct Group {
        kps: BTreeMap<Identifier, KeyPackage>,
        pubkeys: frost::keys::PublicKeyPackage,
    }

    /// A dealer-generated group whose key has the requested parity.
    fn group(min: u16, max: u16, odd: bool) -> Group {
        loop {
            let (shares, pubkeys) =
                frost::keys::generate_with_dealer(max, min, IdentifierList::Default, &mut rng::DeviceRng).unwrap();
            if (pubkeys.verifying_key().serialize().unwrap()[0] == 3) != odd {
                continue;
            }
            let kps = shares.into_iter().map(|(id, s)| (id, KeyPackage::try_from(s).unwrap())).collect();
            return Group { kps, pubkeys };
        }
    }

    fn id(i: u16) -> Identifier {
        Identifier::try_from(i).unwrap()
    }

    fn import(kp: &[u8]) -> Result<FtrKeyInfo, i32> {
        let mut info = FtrKeyInfo { index: 0, min_signers: 0, verifying_share: [0; 33], group_key: [0; 33] };
        match unsafe { ftr_key_package_import(kp.as_ptr(), kp.len(), &mut info) } {
            0 => Ok(info),
            e => Err(e),
        }
    }

    fn device_commit(kp: &[u8]) -> ([u8; 64], frost::round1::SigningCommitments) {
        let (mut n, mut c) = ([0u8; 64], [0u8; 71]);
        assert_eq!(unsafe { ftr_commit(kp.as_ptr(), kp.len(), &mut n, &mut c) }, 0);
        (n, frost::round1::SigningCommitments::deserialize(&c).unwrap())
    }

    fn device_sign(kp: &[u8], nonces: &mut [u8; 64], sp: &[u8], msg: &[u8; 32]) -> Result<[u8; 32], i32> {
        device_sign_at(kp, nonces, sp, msg, &[])
    }

    fn device_sign_at(kp: &[u8], nonces: &mut [u8; 64], sp: &[u8], msg: &[u8; 32], path: &[u32]) -> Result<[u8; 32], i32> {
        device_sign_for(kp, nonces, sp, msg, path, None)
    }

    fn device_sign_for(
        kp: &[u8],
        nonces: &mut [u8; 64],
        sp: &[u8],
        msg: &[u8; 32],
        path: &[u32],
        taproot: Option<Option<[u8; 32]>>,
    ) -> Result<[u8; 32], i32> {
        let mut out = [0u8; 32];
        let root = taproot.flatten();
        let root_ptr = root.as_ref().map_or(core::ptr::null(), |r| r as *const [u8; 32]);
        let r = unsafe {
            ftr_sign(kp.as_ptr(), kp.len(), nonces, sp.as_ptr(), sp.len(), msg, path.as_ptr(), path.len(), taproot.is_some(), root_ptr, &mut out)
        };
        match r {
            0 => Ok(out),
            e => Err(e),
        }
    }

    /// BIP340 verification, as Taproot and Nostr do it, against the 32-byte
    /// x-only key, by k256's verifier rather than the crate under test (#167).
    fn assert_bip340(xonly: &[u8], msg: &[u8; 32], sig: &frost::Signature) {
        let vk = k256::schnorr::VerifyingKey::from_bytes(xonly).unwrap();
        let sig = k256::schnorr::Signature::try_from(&sig.serialize().unwrap()[..]).unwrap();
        vk.verify_raw(msg, &sig).unwrap();
        let mut other = *msg;
        other[0] ^= 1;
        assert!(vk.verify_raw(&other, &sig).is_err());
    }

    /// One full round: participant `dev` signs through the C interface, the
    /// other `signers` with frost-secp256k1-tr directly, as keep would.
    fn round(g: &Group, dev: u16, signers: &[u16], msg: &[u8; 32]) {
        round_from(g, dev, &g.kps[&id(dev)].serialize().unwrap(), signers, msg);
    }

    /// As `round`, with the device holding the key package bytes `kp`.
    fn round_from(g: &Group, dev: u16, kp: &[u8], signers: &[u16], msg: &[u8; 32]) {
        let (mut dev_nonces, dev_commitments) = device_commit(kp);
        let mut nonces = BTreeMap::new();
        let mut commitments = BTreeMap::from([(id(dev), dev_commitments)]);
        for &i in signers.iter().filter(|&&i| i != dev) {
            let (n, c) = frost::round1::commit(g.kps[&id(i)].signing_share(), &mut rng::DeviceRng);
            nonces.insert(id(i), n);
            commitments.insert(id(i), c);
        }
        let package = SigningPackage::new(commitments, msg);
        let sp = package.serialize().unwrap();
        let share = device_sign(kp, &mut dev_nonces, &sp, msg).unwrap();
        assert_eq!(dev_nonces, [0u8; 64]);
        let mut shares = BTreeMap::from([(id(dev), frost::round2::SignatureShare::deserialize(&share).unwrap())]);
        for (i, n) in &nonces {
            shares.insert(*i, frost::round2::sign(&package, n, &g.kps[i]).unwrap());
        }
        let sig = frost::aggregate(&package, &shares, &g.pubkeys).unwrap();
        g.pubkeys.verifying_key().verify(msg, &sig).unwrap();
        assert_bip340(&g.pubkeys.verifying_key().serialize().unwrap()[1..], msg, &sig);
    }

    #[test]
    fn signs_with_keep_in_every_shape() {
        let _g = with_rng();
        for odd in [false, true] {
            let g = group(2, 3, odd);
            round(&g, 1, &[1, 2], &[0x11; 32]);
            round(&g, 3, &[1, 3], &[0x22; 32]);
            round(&g, 2, &[1, 2, 3], &[0x33; 32]);
            let g = group(3, 5, odd);
            round(&g, 5, &[2, 4, 5], &[0x44; 32]);
            round(&g, 1, &[1, 2, 3, 4, 5], &[0x55; 32]);
        }
    }

    #[test]
    fn import_reports_the_key_package() {
        let _g = with_rng();
        let g = group(2, 3, true);
        let kp = &g.kps[&id(2)];
        let bytes = kp.serialize().unwrap();
        assert_eq!(bytes.len(), 136);
        let info = import(&bytes).unwrap();
        assert_eq!((info.index, info.min_signers), (2, 2));
        assert_eq!(info.verifying_share[..], kp.verifying_share().serialize().unwrap()[..]);
        assert_eq!(info.group_key[..], g.pubkeys.verifying_key().serialize().unwrap()[..]);
        assert_eq!(info.group_key[0], 3);
    }

    #[test]
    fn import_rejects_malformed_key_packages() {
        let _g = with_rng();
        let g = group(2, 3, false);
        let kp = &g.kps[&id(1)];
        let good = kp.serialize().unwrap();
        assert_eq!(import(&[]).err(), Some(signer::E_LENGTH));
        assert_eq!(import(&[0u8; 257]).err(), Some(signer::E_LENGTH));
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(import(&trailing).err(), Some(signer::E_NONCANONICAL));
        let mut suite = good.clone();
        suite[1] ^= 1;
        assert_eq!(import(&suite).err(), Some(signer::E_DESERIALIZE));
        assert_eq!(import(&good[..good.len() - 1]).err(), Some(signer::E_DESERIALIZE));
        assert_eq!(unsafe { ftr_key_package_import(core::ptr::null(), 0, core::ptr::null_mut()) }, signer::E_NULL);

        let vk = *kp.verifying_key();
        let other = *g.kps[&id(2)].signing_share();
        let mismatched = KeyPackage::new(id(1), other, *kp.verifying_share(), vk, 2);
        assert_eq!(import(&mismatched.serialize().unwrap()).err(), Some(signer::E_SHARE_MISMATCH));

        let s = *kp.signing_share();
        let vs = VerifyingShare::from(s);
        let wide = KeyPackage::new(Identifier::derive(b"not a u16").unwrap(), s, vs, vk, 2);
        assert_eq!(import(&wide.serialize().unwrap()).err(), Some(signer::E_IDENTIFIER));
        let big = KeyPackage::new(id(17), s, vs, vk, 2);
        assert_eq!(import(&big.serialize().unwrap()).err(), Some(signer::E_THRESHOLD));
        for t in [0u16, 1, 17] {
            let bad = KeyPackage::new(id(1), s, vs, vk, t);
            assert_eq!(import(&bad.serialize().unwrap()).err(), Some(signer::E_THRESHOLD), "min_signers {t}");
        }
        // Header 5, identifier 32, then the signing share.
        assert_eq!(good[37..69], kp.signing_share().serialize()[..]);
        let mut zero = good.clone();
        zero[37..69].fill(0);
        assert_eq!(import(&zero).err(), Some(signer::E_SHARE_MISMATCH));
    }

    /// Builds a package around a fresh device commitment for participant 1 of
    /// a 2-of-3 group, so each test can corrupt one part of it.
    struct Fixture {
        g: Group,
        kp: Vec<u8>,
        nonces: [u8; 64],
        commitments: BTreeMap<Identifier, frost::round1::SigningCommitments>,
    }

    fn fixture() -> Fixture {
        let g = group(2, 3, false);
        let kp = g.kps[&id(1)].serialize().unwrap();
        let (nonces, c1) = device_commit(&kp);
        let (_, c2) = frost::round1::commit(g.kps[&id(2)].signing_share(), &mut rng::DeviceRng);
        let commitments = BTreeMap::from([(id(1), c1), (id(2), c2)]);
        Fixture { g, kp, nonces, commitments }
    }

    #[test]
    fn sign_refuses_and_still_burns_the_nonces() {
        let _g = with_rng();
        let msg = [0x5a; 32];

        let mut f = fixture();
        let sp = SigningPackage::new(f.commitments.clone(), &[0x5b; 32]).serialize().unwrap();
        assert_eq!(device_sign(&f.kp, &mut f.nonces, &sp, &msg), Err(signer::E_MESSAGE));
        assert_eq!(f.nonces, [0u8; 64]);
        let sp = SigningPackage::new(f.commitments.clone(), &msg).serialize().unwrap();
        assert_eq!(device_sign(&f.kp, &mut f.nonces, &sp, &msg), Err(signer::E_NONCES), "replay after a refusal");

        let mut f = fixture();
        let sp = SigningPackage::new(f.commitments.clone(), &[0x5a; 33]).serialize().unwrap();
        assert_eq!(device_sign(&f.kp, &mut f.nonces, &sp, &msg), Err(signer::E_MESSAGE));

        let mut f = fixture();
        let (_, other) = frost::round1::commit(f.g.kps[&id(1)].signing_share(), &mut rng::DeviceRng);
        f.commitments.insert(id(1), other);
        let sp = SigningPackage::new(f.commitments.clone(), &msg).serialize().unwrap();
        assert_eq!(device_sign(&f.kp, &mut f.nonces, &sp, &msg), Err(signer::E_OWN_COMMITMENT));

        let mut f = fixture();
        let (_, c3) = frost::round1::commit(f.g.kps[&id(3)].signing_share(), &mut rng::DeviceRng);
        f.commitments.remove(&id(1));
        f.commitments.insert(id(3), c3);
        let sp = SigningPackage::new(f.commitments.clone(), &msg).serialize().unwrap();
        assert_eq!(device_sign(&f.kp, &mut f.nonces, &sp, &msg), Err(signer::E_OWN_COMMITMENT));

        let mut f = fixture();
        f.commitments.remove(&id(2));
        let sp = SigningPackage::new(f.commitments.clone(), &msg).serialize().unwrap();
        assert_eq!(device_sign(&f.kp, &mut f.nonces, &sp, &msg), Err(signer::E_COMMITMENT_COUNT));

        let mut f = fixture();
        let wide = Identifier::derive(b"not a u16").unwrap();
        let c = f.commitments[&id(2)];
        f.commitments.insert(wide, c);
        let sp = SigningPackage::new(f.commitments.clone(), &msg).serialize().unwrap();
        assert_eq!(device_sign(&f.kp, &mut f.nonces, &sp, &msg), Err(signer::E_IDENTIFIER));

        let mut f = fixture();
        let mut sp = SigningPackage::new(f.commitments.clone(), &msg).serialize().unwrap();
        sp.push(0);
        assert_eq!(device_sign(&f.kp, &mut f.nonces, &sp, &msg), Err(signer::E_NONCANONICAL));
        assert_eq!(f.nonces, [0u8; 64]);

        let mut f = fixture();
        let sp = SigningPackage::new(f.commitments.clone(), &msg).serialize().unwrap();
        assert_eq!(device_sign(&f.kp, &mut f.nonces, &sp[..sp.len() - 1], &msg), Err(signer::E_DESERIALIZE));

        let mut f = fixture();
        let sp = SigningPackage::new(f.commitments.clone(), &msg).serialize().unwrap();
        let mut zero = [0u8; 64];
        assert_eq!(device_sign(&f.kp, &mut zero, &sp, &msg), Err(signer::E_NONCES));
        let mut out = [0u8; 32];
        let r = unsafe {
            ftr_sign(f.kp.as_ptr(), f.kp.len(), &mut f.nonces, core::ptr::null(), 0, &msg, core::ptr::null(), 0, false, core::ptr::null(), &mut out)
        };
        assert_eq!(r, signer::E_NULL);
        assert_eq!(f.nonces, [0u8; 64], "nonces are burned on a null argument too");
    }

    #[test]
    fn a_share_signs_once() {
        let _g = with_rng();
        let msg = [0x77; 32];
        let mut f = fixture();
        let sp = SigningPackage::new(f.commitments.clone(), &msg).serialize().unwrap();
        assert!(device_sign(&f.kp, &mut f.nonces, &sp, &msg).is_ok());
        assert_eq!(device_sign(&f.kp, &mut f.nonces, &sp, &msg), Err(signer::E_NONCES));
    }

    /// The 104-byte layout keep's `serialize_share_for_hardware` writes.
    fn legacy(kp: &KeyPackage, participants: u16, with_threshold: bool) -> Vec<u8> {
        let mut v = kp.signing_share().serialize();
        v.extend(kp.verifying_share().serialize().unwrap());
        v.extend(kp.verifying_key().serialize().unwrap());
        v.extend(identifier_u16(kp).to_le_bytes());
        v.extend(participants.to_le_bytes());
        if with_threshold {
            v.extend(kp.min_signers().to_le_bytes());
        }
        v
    }

    fn identifier_u16(kp: &KeyPackage) -> u16 {
        signer::identifier_index(kp.identifier()).unwrap()
    }

    fn from_legacy(bytes: &[u8]) -> Result<(Vec<u8>, u16), i32> {
        let (mut out, mut len, mut participants) = ([0u8; 256], 0usize, 0u16);
        match unsafe { ftr_key_package_from_legacy(bytes.as_ptr(), bytes.len(), &mut out, &mut len, &mut participants) } {
            0 => Ok((out[..len].to_vec(), participants)),
            e => Err(e),
        }
    }

    #[test]
    fn legacy_shares_become_the_same_key_package() {
        let _g = with_rng();
        for odd in [false, true] {
            let g = group(3, 5, odd);
            let mut device = Vec::new();
            for kp in g.kps.values() {
                let (rebuilt, n) = from_legacy(&legacy(kp, 5, true)).unwrap();
                assert_eq!(rebuilt, kp.serialize().unwrap());
                assert_eq!(n, 5);
                if identifier_u16(kp) == 4 {
                    device = rebuilt;
                }
            }
            round_from(&g, 4, &device, &[1, 4, 5], &[0x67; 32]);
        }
        let g = group(2, 3, false);
        let kp = &g.kps[&id(3)];
        let (rebuilt, n) = from_legacy(&legacy(kp, 3, false)).unwrap();
        assert_eq!((&rebuilt, n), (&kp.serialize().unwrap(), 3), "102-byte form means min_signers 2");
        round_from(&g, 3, &rebuilt, &[2, 3], &[0x66; 32]);
    }

    #[test]
    fn legacy_shares_that_do_not_check_out_are_refused() {
        let _g = with_rng();
        let g = group(2, 3, false);
        let kp = &g.kps[&id(2)];
        let good = legacy(kp, 3, true);
        assert_eq!(from_legacy(&good[..103]).err(), Some(signer::E_LENGTH));
        let mut flipped = good.clone();
        flipped[0] ^= 1;
        assert_eq!(from_legacy(&flipped).err(), Some(signer::E_SHARE_MISMATCH));
        let mut vs = good.clone();
        vs[33] ^= 1;
        assert!(from_legacy(&vs).is_err());
        let set = |at: usize, v: u16| {
            let mut b = good.clone();
            b[at..at + 2].copy_from_slice(&v.to_le_bytes());
            b
        };
        assert_eq!(from_legacy(&set(98, 0)).err(), Some(signer::E_THRESHOLD), "index 0");
        assert_eq!(from_legacy(&set(98, 4)).err(), Some(signer::E_THRESHOLD), "index above participants");
        assert_eq!(from_legacy(&set(100, 17)).err(), Some(signer::E_THRESHOLD), "participants above 16");
        assert_eq!(from_legacy(&set(102, 4)).err(), Some(signer::E_THRESHOLD), "min_signers above participants");
        assert_eq!(from_legacy(&set(102, 1)).err(), Some(signer::E_THRESHOLD), "min_signers 1");
    }

    #[test]
    fn the_c_header_agrees() {
        let header = include_str!("../../include/frost_tr.h");
        let define = |name: &str| -> i64 {
            let line = header
                .lines()
                .find(|l| l.split_whitespace().nth(1) == Some(name) && l.starts_with("#define"))
                .unwrap_or_else(|| panic!("{name} missing from frost_tr.h"));
            line.split_whitespace().nth(2).unwrap().parse().unwrap()
        };
        let expected: &[(&str, i64)] = &[
            ("FTR_KEY_PACKAGE_MAX", signer::KEY_PACKAGE_MAX as i64),
            ("FTR_NONCES_LEN", signer::NONCES_LEN as i64),
            ("FTR_COMMITMENTS_LEN", signer::COMMITMENTS_LEN as i64),
            ("FTR_SIGNATURE_SHARE_LEN", signer::SIGNATURE_SHARE_LEN as i64),
            ("FTR_MESSAGE_LEN", signer::MESSAGE_LEN as i64),
            ("FTR_MAX_SIGNERS", signer::MAX_SIGNERS as i64),
            ("FTR_SIGNING_PACKAGE_MAX", signer::SIGNING_PACKAGE_MAX as i64),
            ("FTR_E_NULL", signer::E_NULL as i64),
            ("FTR_E_LENGTH", signer::E_LENGTH as i64),
            ("FTR_E_DESERIALIZE", signer::E_DESERIALIZE as i64),
            ("FTR_E_NONCANONICAL", signer::E_NONCANONICAL as i64),
            ("FTR_E_SHARE_MISMATCH", signer::E_SHARE_MISMATCH as i64),
            ("FTR_E_IDENTIFIER", signer::E_IDENTIFIER as i64),
            ("FTR_E_THRESHOLD", signer::E_THRESHOLD as i64),
            ("FTR_E_MESSAGE", signer::E_MESSAGE as i64),
            ("FTR_E_COMMITMENT_COUNT", signer::E_COMMITMENT_COUNT as i64),
            ("FTR_E_OWN_COMMITMENT", signer::E_OWN_COMMITMENT as i64),
            ("FTR_E_NONCES", signer::E_NONCES as i64),
            ("FTR_E_SIGN", signer::E_SIGN as i64),
            ("FTR_E_SELFCHECK", signer::E_SELFCHECK as i64),
            ("FTR_E_PATH", signer::E_PATH as i64),
            ("FTR_E_TWEAK", signer::E_TWEAK as i64),
            ("FTR_E_KEY", kfp::E_KEY as i64),
            ("FTR_E_DECRYPT", kfp::E_DECRYPT as i64),
            ("FTR_E_CAPACITY", kfp::E_CAPACITY as i64),
            ("FTR_KFP_MAX_PLAINTEXT", kfp::MAX_PLAINTEXT as i64),
            ("FTR_MAX_PATH_DEPTH", bip32::MAX_DEPTH as i64),
        ];
        for (name, value) in expected {
            assert_eq!(define(name), *value, "{name}");
        }
        assert_eq!(core::mem::size_of::<FtrKeyInfo>(), 70);
        assert!(header.contains("_Static_assert(sizeof(ftr_key_info_t) == 70"));
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn bip32_vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../vectors/bip32.json")).unwrap()
    }

    #[test]
    fn bip32_tweaks_match_keep_byte_for_byte() {
        let v = bip32_vectors();
        let mut cases = 0;
        for g in v["groups"].as_array().unwrap() {
            let kps: Vec<KeyPackage> =
                g["key_packages"].as_array().unwrap().iter().map(|h| KeyPackage::deserialize(&unhex(h.as_str().unwrap())).unwrap()).collect();
            let vk = unhex(g["group_key"].as_str().unwrap());
            let xonly: [u8; 32] = vk[1..33].try_into().unwrap();
            for c in g["cases"].as_array().unwrap() {
                let path: Vec<u32> = c["path"].as_array().unwrap().iter().map(|i| i.as_u64().unwrap() as u32).collect();
                let t: [u8; 32] = bip32::aggregate_tweak(&xonly, &path).unwrap().to_bytes().into();
                assert_eq!(t[..], unhex(c["aggregate_tweak"].as_str().unwrap())[..], "aggregate tweak {path:?}");
                for (kp, want) in kps.iter().zip(c["tweaked_key_packages"].as_array().unwrap()) {
                    let tweaked = bip32::tweak(kp, &path).unwrap();
                    assert_eq!(tweaked.serialize().unwrap(), unhex(want.as_str().unwrap()), "{path:?}");
                    assert_eq!(tweaked.verifying_key().serialize().unwrap()[1..], unhex(c["child_pubkey"].as_str().unwrap())[..]);
                }
                cases += 1;
            }
        }
        assert_eq!(cases, 13);
    }

    /// The device signs under the derived key next to keep's own tweaked
    /// packages, and keep's tweaked public key package aggregates it.
    #[test]
    fn signs_under_derived_keys_with_keep() {
        let _g = with_rng();
        let v = bip32_vectors();
        for g in v["groups"].as_array().unwrap() {
            let min = g["min_signers"].as_u64().unwrap() as usize;
            let kps: Vec<Vec<u8>> = g["key_packages"].as_array().unwrap().iter().map(|h| unhex(h.as_str().unwrap())).collect();
            for c in g["cases"].as_array().unwrap() {
                let path: Vec<u32> = c["path"].as_array().unwrap().iter().map(|i| i.as_u64().unwrap() as u32).collect();
                let theirs: Vec<KeyPackage> = c["tweaked_key_packages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|h| KeyPackage::deserialize(&unhex(h.as_str().unwrap())).unwrap())
                    .collect();
                let pubkeys = frost::keys::PublicKeyPackage::deserialize(&unhex(c["tweaked_public_key_package"].as_str().unwrap())).unwrap();
                let msg = [0x3cu8; 32];
                let dev = 0;
                let (mut dev_nonces, dev_c) = device_commit(&kps[dev]);
                let dev_id = *theirs[dev].identifier();
                let mut commitments = BTreeMap::from([(dev_id, dev_c)]);
                let mut nonces = BTreeMap::new();
                for kp in theirs.iter().skip(1).take(min - 1) {
                    let (n, c) = frost::round1::commit(kp.signing_share(), &mut rng::DeviceRng);
                    nonces.insert(*kp.identifier(), (n, kp));
                    commitments.insert(*kp.identifier(), c);
                }
                let package = SigningPackage::new(commitments, &msg);
                let share = device_sign_at(&kps[dev], &mut dev_nonces, &package.serialize().unwrap(), &msg, &path).unwrap();
                let mut shares = BTreeMap::from([(dev_id, frost::round2::SignatureShare::deserialize(&share).unwrap())]);
                for (id, (n, kp)) in &nonces {
                    shares.insert(*id, frost::round2::sign(&package, n, kp).unwrap());
                }
                let sig = frost::aggregate(&package, &shares, &pubkeys).unwrap();
                pubkeys.verifying_key().verify(&msg, &sig).unwrap();
                assert_eq!(pubkeys.verifying_key().serialize().unwrap()[1..], unhex(c["child_pubkey"].as_str().unwrap())[..]);
                assert_bip340(&unhex(c["child_pubkey"].as_str().unwrap()), &msg, &sig);
            }
        }
    }

    #[test]
    fn bip32_paths_keep_refuses_are_refused() {
        let _g = with_rng();
        let msg = [0x41; 32];
        let bad: &[&[u32]] = &[&[bip32::HARDENED], &[0, 0x8000_0005], &[0; 9]];
        for path in bad {
            let mut f = fixture();
            let sp = SigningPackage::new(f.commitments.clone(), &msg).serialize().unwrap();
            let r = device_sign_at(&f.kp, &mut f.nonces, &sp, &msg, path);
            assert_eq!(r, Err(signer::E_PATH), "{path:?}");
            assert_eq!(f.nonces, [0u8; 64], "nonces burned for {path:?}");
        }
        let mut f = fixture();
        let sp = SigningPackage::new(f.commitments.clone(), &msg).serialize().unwrap();
        let mut out = [0u8; 32];
        let r = unsafe {
            ftr_sign(f.kp.as_ptr(), f.kp.len(), &mut f.nonces, sp.as_ptr(), sp.len(), &msg, core::ptr::null(), 2, false, core::ptr::null(), &mut out)
        };
        assert_eq!(r, signer::E_NULL, "a null path with a length is refused");
        assert_eq!(f.nonces, [0u8; 64]);
    }

    fn taproot_vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../vectors/taproot.json")).unwrap()
    }

    fn case_taproot(c: &serde_json::Value) -> Option<Option<[u8; 32]>> {
        Some(c["merkle_root"].as_str().map(|h| unhex(h).try_into().unwrap()))
    }

    fn case_path(c: &serde_json::Value) -> Vec<u32> {
        c["path"].as_array().unwrap().iter().map(|i| i.as_u64().unwrap() as u32).collect()
    }

    #[test]
    fn taproot_spend_keys_match_keep_byte_for_byte() {
        let v = taproot_vectors();
        let mut cases = 0;
        for g in v["groups"].as_array().unwrap() {
            let kps: Vec<KeyPackage> =
                g["key_packages"].as_array().unwrap().iter().map(|h| KeyPackage::deserialize(&unhex(h.as_str().unwrap())).unwrap()).collect();
            for c in g["cases"].as_array().unwrap() {
                let path = case_path(c);
                for (kp, want) in kps.iter().zip(c["tweaked_key_packages"].as_array().unwrap()) {
                    let tweaked = signer::spend_key(kp.clone(), &path, case_taproot(c)).unwrap();
                    assert_eq!(tweaked.serialize().unwrap(), unhex(want.as_str().unwrap()), "{path:?} {}", c["merkle_root"]);
                    assert_eq!(tweaked.verifying_key().serialize().unwrap()[1..], unhex(c["output_key"].as_str().unwrap())[..]);
                }
                let spk = unhex(c["script_pubkey"].as_str().unwrap());
                assert_eq!(spk[..2], [0x51, 0x20], "P2TR");
                assert_eq!(spk[2..], unhex(c["output_key"].as_str().unwrap())[..], "the output key is the scriptPubKey's");
                cases += 1;
            }
        }
        assert_eq!(cases, 24);
    }

    /// The device signs a key-path spend next to keep's own tweaked packages,
    /// and the signature verifies under the output key of the scriptPubKey keep
    /// pays to.
    #[test]
    fn signs_key_path_spends_with_keep() {
        let _g = with_rng();
        let v = taproot_vectors();
        for g in v["groups"].as_array().unwrap() {
            let min = g["min_signers"].as_u64().unwrap() as usize;
            let kps: Vec<Vec<u8>> = g["key_packages"].as_array().unwrap().iter().map(|h| unhex(h.as_str().unwrap())).collect();
            for c in g["cases"].as_array().unwrap() {
                let path = case_path(c);
                let theirs: Vec<KeyPackage> = c["tweaked_key_packages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|h| KeyPackage::deserialize(&unhex(h.as_str().unwrap())).unwrap())
                    .collect();
                let pubkeys = frost::keys::PublicKeyPackage::deserialize(&unhex(c["tweaked_public_key_package"].as_str().unwrap())).unwrap();
                let msg = [0x5au8; 32];
                let (mut dev_nonces, dev_c) = device_commit(&kps[0]);
                let dev_id = *theirs[0].identifier();
                let mut commitments = BTreeMap::from([(dev_id, dev_c)]);
                let mut nonces = BTreeMap::new();
                for kp in theirs.iter().skip(1).take(min - 1) {
                    let (n, c) = frost::round1::commit(kp.signing_share(), &mut rng::DeviceRng);
                    nonces.insert(*kp.identifier(), (n, kp));
                    commitments.insert(*kp.identifier(), c);
                }
                let package = SigningPackage::new(commitments, &msg);
                let share = device_sign_for(&kps[0], &mut dev_nonces, &package.serialize().unwrap(), &msg, &path, case_taproot(c)).unwrap();
                let mut shares = BTreeMap::from([(dev_id, frost::round2::SignatureShare::deserialize(&share).unwrap())]);
                for (id, (n, kp)) in &nonces {
                    shares.insert(*id, frost::round2::sign(&package, n, kp).unwrap());
                }
                let sig = frost::aggregate(&package, &shares, &pubkeys).unwrap();
                let output_key = unhex(c["output_key"].as_str().unwrap());
                let mut lift = vec![0x02];
                lift.extend(&output_key);
                frost::VerifyingKey::deserialize(&lift).unwrap().verify(&msg, &sig).unwrap();
                assert_bip340(&output_key, &msg, &sig);
            }
        }
    }

    /// Without the tweak, or with another merkle root, the device's share does
    /// not fit keep's key-path spend: aggregation refuses it.
    #[test]
    fn a_share_for_another_key_does_not_aggregate() {
        let _g = with_rng();
        let v = taproot_vectors();
        let g = &v["groups"][0];
        let kps: Vec<Vec<u8>> = g["key_packages"].as_array().unwrap().iter().map(|h| unhex(h.as_str().unwrap())).collect();
        let c = &g["cases"][5];
        assert!(c["merkle_root"].is_string());
        let theirs = KeyPackage::deserialize(&unhex(c["tweaked_key_packages"][1].as_str().unwrap())).unwrap();
        let pubkeys = frost::keys::PublicKeyPackage::deserialize(&unhex(c["tweaked_public_key_package"].as_str().unwrap())).unwrap();
        for wrong in [None, Some(None), Some(Some([7u8; 32]))] {
            let msg = [0x6bu8; 32];
            let (mut dev_nonces, dev_c) = device_commit(&kps[0]);
            let (n, peer_c) = frost::round1::commit(theirs.signing_share(), &mut rng::DeviceRng);
            let dev_id = *KeyPackage::deserialize(&kps[0]).unwrap().identifier();
            let package = SigningPackage::new(BTreeMap::from([(dev_id, dev_c), (*theirs.identifier(), peer_c)]), &msg);
            let share = device_sign_for(&kps[0], &mut dev_nonces, &package.serialize().unwrap(), &msg, &[], wrong).unwrap();
            let shares = BTreeMap::from([
                (dev_id, frost::round2::SignatureShare::deserialize(&share).unwrap()),
                (*theirs.identifier(), frost::round2::sign(&package, &n, &theirs).unwrap()),
            ]);
            assert!(frost::aggregate(&package, &shares, &pubkeys).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn a_merkle_root_without_the_tweak_is_refused() {
        let _g = with_rng();
        let msg = [0x42; 32];
        let mut f = fixture();
        let sp = SigningPackage::new(f.commitments.clone(), &msg).serialize().unwrap();
        let root = [9u8; 32];
        let mut out = [0u8; 32];
        let r = unsafe {
            ftr_sign(f.kp.as_ptr(), f.kp.len(), &mut f.nonces, sp.as_ptr(), sp.len(), &msg, core::ptr::null(), 0, false, &root, &mut out)
        };
        assert_eq!(r, signer::E_TWEAK);
        assert_eq!(f.nonces, [0u8; 64], "nonces are burned");
        assert_eq!(out, [0u8; 32]);
    }

    fn kfp_vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../vectors/kfp.json")).unwrap()
    }

    fn arr32(h: &str) -> [u8; 32] {
        unhex(h).try_into().unwrap()
    }

    /// Each member's (key package, vector) pair, in the vector file's order.
    fn kfp_members(v: &serde_json::Value) -> Vec<(Vec<u8>, serde_json::Value, [u8; 32], u16)> {
        let mut out = Vec::new();
        for g in v["groups"].as_array().unwrap() {
            let group: [u8; 32] = unhex(g["group_key"].as_str().unwrap())[1..33].try_into().unwrap();
            let n = g["members"].as_array().unwrap().len() as u16;
            for (kp, m) in g["key_packages"].as_array().unwrap().iter().zip(g["members"].as_array().unwrap()) {
                out.push((unhex(kp.as_str().unwrap()), m.clone(), group, n));
            }
        }
        out
    }

    #[test]
    fn kfp_transport_keys_and_proofs_match_keep() {
        let v = kfp_vectors();
        for (kp, m, _, _) in kfp_members(&v) {
            let mut transport = [0u8; 32];
            assert_eq!(unsafe { ftr_kfp_transport_pubkey(kp.as_ptr(), kp.len(), &mut transport) }, 0);
            assert_eq!(transport, arr32(m["transport_pubkey"].as_str().unwrap()), "transport key of {}", m["index"]);
            let key = signer::load(&kp).unwrap();
            let share_key = k256::schnorr::VerifyingKey::from_bytes(&key.verifying_share().serialize().unwrap()[1..]).unwrap();
            for p in m["proofs"].as_array().unwrap() {
                let ts = p["timestamp"].as_u64().unwrap();
                // keep signs with zero aux: the same aux gives keep's bytes.
                let keep = kfp::announce_proof_with_aux(&key, &transport, ts, &[0u8; 32]).unwrap();
                assert_eq!(keep[..], unhex(p["proof"].as_str().unwrap())[..], "proof at {ts}");
                // The device's own aux gives a different signature keep still verifies.
                let mut sig = [0u8; 64];
                assert_eq!(unsafe { ftr_kfp_announce_proof(kp.as_ptr(), kp.len(), ts, &mut sig) }, 0);
                assert_ne!(sig, keep);
                let message = kfp::proof_message(&key, &transport, ts).unwrap();
                share_key.verify_raw(&message, &k256::schnorr::Signature::try_from(&sig[..]).unwrap()).unwrap();
            }
        }
    }

    /// The announce keep publishes: its proof is the device's for the same
    /// timestamp, it is authored by the transport key, and its p tags are the
    /// rendezvous addresses of every other member in index order.
    #[test]
    fn kfp_announces_and_rendezvous_match_keep() {
        let v = kfp_vectors();
        for (kp, m, group, n) in kfp_members(&v) {
            let index = m["index"].as_u64().unwrap() as u16;
            let ann = &m["announce"];
            assert_eq!(ann["pubkey"], m["transport_pubkey"]);
            let content: serde_json::Value = serde_json::from_str(ann["content"].as_str().unwrap()).unwrap();
            let ts = content["timestamp"].as_u64().unwrap();
            let transport = arr32(m["transport_pubkey"].as_str().unwrap());
            let sig = kfp::announce_proof_with_aux(&signer::load(&kp).unwrap(), &transport, ts, &[0u8; 32]).unwrap();
            assert_eq!(hex_lower(&sig), content["proof_signature"].as_str().unwrap());
            let p_tags: Vec<&str> =
                ann["tags"].as_array().unwrap().iter().filter(|t| t[0] == "p").map(|t| t[1].as_str().unwrap()).collect();
            let others: Vec<u16> = (1..=n).filter(|i| *i != index).collect();
            assert_eq!(p_tags.len(), others.len());
            for (j, tag) in others.iter().zip(p_tags) {
                let mut addr = [0u8; 32];
                assert_eq!(unsafe { ftr_kfp_rendezvous(&group, *j, &mut addr) }, 0);
                assert_eq!(hex_lower(&addr), tag, "rendezvous of {j}");
            }
        }
    }

    fn hex_lower(b: &[u8]) -> alloc::string::String {
        b.iter().map(|x| alloc::format!("{x:02x}")).collect()
    }

    fn sha256_hex(b: &[u8]) -> alloc::string::String {
        use sha2::{Digest, Sha256};
        hex_lower(&Sha256::digest(b))
    }

    fn open(kp: &[u8], sender: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, i32> {
        let mut out = vec![0u8; kfp::MAX_PLAINTEXT];
        let mut len = 0usize;
        match unsafe { ftr_kfp_open(kp.as_ptr(), kp.len(), sender, payload.as_ptr(), payload.len(), out.as_mut_ptr(), out.len(), &mut len) } {
            0 => Ok(out[..len].to_vec()),
            e => Err(e),
        }
    }

    /// NIP-44 v2 against the nostr crate keep uses: the device's payload for a
    /// given nonce is keep's byte for byte, both ways it opens, and keep's own
    /// sealed events open to the plaintext keep wrote.
    #[test]
    fn kfp_nip44_matches_keep() {
        let _g = with_rng();
        let v = kfp_vectors();
        let mut checked = 0;
        for (kp_bytes, m, _, _) in kfp_members(&v) {
            let kp = signer::load(&kp_bytes).unwrap();
            let peer = arr32(m["peer_pubkey"].as_str().unwrap());
            for (i, c) in m["nip44"].as_array().unwrap().iter().enumerate() {
                let len = c["length"].as_u64().unwrap() as usize;
                let plaintext: Vec<u8> = (0..len).map(|b| (b * 7 + i) as u8).collect();
                let mut sealed = vec![0u8; 90_000];
                let n = kfp::seal_with_nonce(&kp, &peer, &plaintext, &arr32(c["nonce"].as_str().unwrap()), &mut sealed).unwrap();
                let payload = sealed[..n].to_vec();
                match c["payload"].as_str() {
                    Some(want) => {
                        assert_eq!(core::str::from_utf8(&payload).unwrap(), want, "length {len}");
                        assert_eq!(open(&kp_bytes, &peer, want.as_bytes()).unwrap(), plaintext);
                    }
                    None => assert_eq!(sha256_hex(&payload), c["payload_sha256"].as_str().unwrap(), "length {len}"),
                }
                assert_eq!(open(&kp_bytes, &peer, &payload).unwrap(), plaintext);
                checked += 1;
            }
            for e in m["events"].as_array().unwrap() {
                let ev = &e["event"];
                let sender = arr32(ev["pubkey"].as_str().unwrap());
                let plain = open(&kp_bytes, &sender, ev["content"].as_str().unwrap().as_bytes()).unwrap();
                assert_eq!(core::str::from_utf8(&plain).unwrap(), e["plaintext"].as_str().unwrap());
            }
        }
        assert_eq!(checked, 11 * 15);
    }

    #[test]
    fn kfp_open_refuses_what_it_should() {
        use base64ct::Encoding;
        let _g = with_rng();
        let v = kfp_vectors();
        let (kp, m, _, _) = kfp_members(&v).remove(0);
        let peer = arr32(m["peer_pubkey"].as_str().unwrap());
        let good = m["nip44"][3]["payload"].as_str().unwrap().as_bytes().to_vec();
        assert!(open(&kp, &peer, &good).is_ok());
        let mut raw = base64ct::Base64::decode_vec(core::str::from_utf8(&good).unwrap()).unwrap();
        let encode = |r: &[u8]| base64ct::Base64::encode_string(r).into_bytes();
        for at in [0usize, 1, 40, raw.len() - 1] {
            let mut t = raw.clone();
            t[at] ^= 1;
            assert_eq!(open(&kp, &peer, &encode(&t)), Err(kfp::E_DECRYPT), "flipped byte {at}");
        }
        let other = arr32(m["transport_pubkey"].as_str().unwrap());
        assert_eq!(open(&kp, &other, &good), Err(kfp::E_DECRYPT), "another sender");
        assert_eq!(open(&kp, &[0u8; 32], &good), Err(kfp::E_KEY), "not a point");
        assert_eq!(open(&kp, &peer, b"not base64!"), Err(kfp::E_DECRYPT));
        raw.truncate(98);
        assert_eq!(open(&kp, &peer, &encode(&raw)), Err(kfp::E_DECRYPT), "too short");
        assert_eq!(open(&kp, &peer, &vec![b'A'; 90_000]), Err(kfp::E_CAPACITY), "too long");
        let mut out = [0u8; 4];
        let mut len = 0usize;
        let r = unsafe { ftr_kfp_open(kp.as_ptr(), kp.len(), &peer, good.as_ptr(), good.len(), out.as_mut_ptr(), out.len(), &mut len) };
        assert_eq!(r, kfp::E_CAPACITY);
        assert_eq!(out, [0u8; 4], "nothing written when it does not fit");
        // In place is refused: the output may not alias the input.
        let mut buf = good.clone();
        let r = unsafe { ftr_kfp_open(kp.as_ptr(), kp.len(), &peer, buf.as_ptr(), buf.len(), buf.as_mut_ptr(), buf.len(), &mut len) };
        assert_eq!(r, signer::E_NULL);
        let mut buf = vec![b'x'; 256];
        let r = unsafe { ftr_kfp_seal(kp.as_ptr(), kp.len(), &peer, buf.as_ptr(), 5, buf.as_mut_ptr().add(4), 200, &mut len) };
        assert_eq!(r, signer::E_NULL);
        let mut sealed = [0u8; 8];
        let r = unsafe { ftr_kfp_seal(kp.as_ptr(), kp.len(), &peer, b"x".as_ptr(), 1, sealed.as_mut_ptr(), sealed.len(), &mut len) };
        assert_eq!(r, kfp::E_CAPACITY);
        let r = unsafe { ftr_kfp_seal(kp.as_ptr(), kp.len(), &peer, b"".as_ptr(), 0, sealed.as_mut_ptr(), sealed.len(), &mut len) };
        assert_eq!(r, kfp::E_CAPACITY, "an empty message cannot be sealed");
    }

    /// Two seals of one message use fresh nonces from the device RNG.
    #[test]
    fn kfp_seal_draws_a_fresh_nonce() {
        let _g = with_rng();
        let v = kfp_vectors();
        let (kp, m, _, _) = kfp_members(&v).remove(0);
        let peer = arr32(m["peer_pubkey"].as_str().unwrap());
        let seal = || {
            let mut out = vec![0u8; 256];
            let mut len = 0usize;
            assert_eq!(unsafe { ftr_kfp_seal(kp.as_ptr(), kp.len(), &peer, b"hello".as_ptr(), 5, out.as_mut_ptr(), out.len(), &mut len) }, 0);
            out.truncate(len);
            out
        };
        let (a, b) = (seal(), seal());
        assert_ne!(a, b);
        assert_eq!(open(&kp, &peer, &a).unwrap(), b"hello");
        assert_eq!(open(&kp, &peer, &b).unwrap(), b"hello");
    }

    /// NIP-01 ids of keep events (including every escaped character) and a
    /// BIP-340 signature by the transport key that verifies.
    #[test]
    fn kfp_event_ids_and_signatures() {
        let _g = with_rng();
        let v = kfp_vectors();
        let (kp, m, _, _) = kfp_members(&v).remove(0);
        for e in v["serializations"].as_array().unwrap() {
            let ser = e["serialized"].as_str().unwrap().as_bytes();
            let (mut id, mut sig) = ([0u8; 32], [0u8; 64]);
            assert_eq!(unsafe { ftr_kfp_sign_event(kp.as_ptr(), kp.len(), ser.as_ptr(), ser.len(), &mut id, &mut sig) }, 0);
            assert_eq!(hex_lower(&id), e["id"].as_str().unwrap());
            let vk = k256::schnorr::VerifyingKey::from_bytes(&unhex(m["transport_pubkey"].as_str().unwrap())).unwrap();
            vk.verify_raw(&id, &k256::schnorr::Signature::try_from(&sig[..]).unwrap()).unwrap();
        }
    }

    #[test]
    fn kfp_session_ids_match_keep() {
        let v = kfp_vectors();
        for c in v["sessions"].as_array().unwrap() {
            let message = unhex(c["message"].as_str().unwrap());
            let salt = unhex(c["salt"].as_str().unwrap());
            let participants: Vec<u16> = c["participants"].as_array().unwrap().iter().map(|i| i.as_u64().unwrap() as u16).collect();
            let mut out = [0u8; 32];
            let r = unsafe {
                ftr_kfp_session_id(
                    message.as_ptr(),
                    message.len(),
                    participants.as_ptr(),
                    participants.len(),
                    c["threshold"].as_u64().unwrap() as u16,
                    salt.as_ptr(),
                    salt.len(),
                    &mut out,
                )
            };
            assert_eq!(r, 0);
            assert_eq!(hex_lower(&out), c["id"].as_str().unwrap());
        }
        let mut out = [0u8; 32];
        let none: [u16; 0] = [];
        assert_eq!(unsafe { ftr_kfp_session_id([1u8].as_ptr(), 1, none.as_ptr(), 0, 2, core::ptr::null(), 0, &mut out) }, signer::E_LENGTH);
        let many = [1u16; 17];
        assert_eq!(unsafe { ftr_kfp_session_id([1u8].as_ptr(), 1, many.as_ptr(), 17, 2, core::ptr::null(), 0, &mut out) }, signer::E_LENGTH);
    }

    /// keep's salts: an attempt counter then the path and the tweak marker.
    #[test]
    fn kfp_salt_binding() {
        let binds = |salt: &[u8], path: &[u32], taproot: bool, root: Option<&[u8; 32]>| unsafe {
            ftr_kfp_salt_binds(salt.as_ptr(), salt.len(), path.as_ptr(), path.len(), taproot, root.map_or(core::ptr::null(), |r| r))
        };
        let attempt = |n: u64| n.to_be_bytes().to_vec();
        let root = [0xab; 32];
        assert_eq!(binds(&[], &[], false, None), 1);
        assert_eq!(binds(&attempt(3), &[], false, None), 1, "a retry of a plain request");
        assert_eq!(binds(&[], &[0], false, None), 0, "a path needs a salt");
        assert_eq!(binds(&[], &[], true, None), 0, "a tweak needs a salt");
        let path_salt = [attempt(0), 0u32.to_be_bytes().to_vec(), 7u32.to_be_bytes().to_vec()].concat();
        assert_eq!(binds(&path_salt, &[0, 7], false, None), 1);
        assert_eq!(binds(&path_salt, &[0, 8], false, None), 0);
        assert_eq!(binds(&path_salt, &[0], false, None), 0);
        let bip86 = [attempt(1), vec![0xff, b'T', b'R', 0]].concat();
        assert_eq!(binds(&bip86, &[], true, None), 1);
        assert_eq!(binds(&bip86, &[], false, None), 0);
        assert_eq!(binds(&bip86, &[], true, Some(&root)), 0);
        let tree = [attempt(2), 1u32.to_be_bytes().to_vec(), vec![0xff, b'T', b'R', 1], root.to_vec()].concat();
        assert_eq!(binds(&tree, &[1], true, Some(&root)), 1);
        assert_eq!(binds(&tree, &[1], true, Some(&[0xac; 32])), 0);
        assert_eq!(binds(&tree[..7], &[], false, None), 0, "shorter than the counter");
        assert_eq!(binds(&bip86, &[], false, Some(&root)), signer::E_TWEAK, "a root without the tweak");
        // A hardened index could read as the tweak marker; keep refuses it.
        assert_eq!(binds(&bip86, &[0xff54_5200], false, None), 0);
        assert_eq!(binds(&[attempt(0), vec![0x80, 0, 0, 0]].concat(), &[0x8000_0000], false, None), 0);
        assert_eq!(binds(&[], &[0; 9], false, None), signer::E_PATH);
        // keep's own vectors use these salts.
        let v = kfp_vectors();
        let s = &v["sessions"];
        assert_eq!(unhex(s[2]["salt"].as_str().unwrap()), path_salt);
        assert_eq!(unhex(s[3]["salt"].as_str().unwrap()), bip86);
        assert_eq!(unhex(s[4]["salt"].as_str().unwrap()), tree);
    }

    #[test]
    fn sizes_are_pinned() {
        let _g = with_rng();
        let g = group(2, 16, false);
        let mut commitments = BTreeMap::new();
        for i in 1..=16u16 {
            let (_, c) = frost::round1::commit(g.kps[&id(i)].signing_share(), &mut rng::DeviceRng);
            assert_eq!(c.serialize().unwrap().len(), signer::COMMITMENTS_LEN);
            commitments.insert(id(i), c);
        }
        let sp = SigningPackage::new(commitments, &[0u8; 32]).serialize().unwrap();
        assert_eq!(sp.len(), signer::SIGNING_PACKAGE_MAX);
        assert_eq!(signer::SIGNING_PACKAGE_MAX, 1687);
        assert_eq!(g.kps[&id(16)].serialize().unwrap().len(), 136);
    }
}
