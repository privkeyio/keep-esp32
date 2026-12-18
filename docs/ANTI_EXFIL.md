# Anti-exfil for FROST signing (design, issue #164)

Status: **proposal for discussion.** Nothing here is implemented. The issue asks for a design to be agreed before any code is written.

Statements are tagged as follows:

- **[est]** is an established result or a documented behaviour of a named protocol or library.
- **[code]** was read from the code at the commit this document was written against: `components/frost_tr`, `main/frost_signer.c`, frost-core 3.0.0 and frost-secp256k1-tr 3.0.0 from the cargo registry, and keep at v0.16.0.
- **[analysis]** is this document's own reasoning. It has not been reviewed or proven.
- **[unverified]** is recalled from memory and was not checked against the source while writing. Check it before relying on it.

## 1. Where things stand

Signing goes through `components/frost_tr`, which wraps ZF FROST (`frost-secp256k1-tr` 3.0.0 on k256). `main/frost_signer.c` calls it through `ftr_commit` and `ftr_sign`. The issue points at `main/psbt.c` and secp256k1-zkp's `ecdsa_s2c`, but FROST signing goes through neither: #178 moved signing to `frost_tr` and stopped building `secp256k1-frost`'s FROST module (`ENABLE_MODULE_FROST`) **[code]**.

| Step | Device | Host (keep over USB JSON-RPC) |
|---|---|---|
| `frost_commit` | `frost::round1::commit(share, DeviceRng)` draws the hiding nonce `d` and the binding nonce `e`. Each is `H3(32 random bytes ‖ share)`. The device keeps the 64 nonce bytes in RAM and returns `SigningCommitments (D, E)`. | Publishes `(D, E)` to the coordinator and its peers. |
| `frost_sign` | Rebuilds the nonces with `SigningNonces::from_nonces`, checks that its own `(D, E)` appears unchanged in the `SigningPackage`, runs `round2::sign`, re-verifies its own share, and wipes the nonces. | Verifies `z_i` against keep's pinned key package (keep ≥ v0.16.0), then publishes keep's own serialization of it. |

Where the outputs go **[code]**:

- **KFP v2 (`keep-frost-net`).** Commitments and shares are NIP-44-encrypted to each recipient. Every peer, and the coordinator, sees `(D_i, E_i)` and `z_i`.
- **keep-cli's hardware path (`keep-cli/src/commands/frost_network/hardware.rs`).** It publishes the commitment and the share as plaintext kind-21105 event content. Anyone who can read the relay sees both.
- **Device-side KFP.** The device's KFP primitives (`ftr_kfp_*`, #180) exist in `frost_tr`, but nothing in `main/` calls them yet.

## 2. Threat model

**Adversary.** The attacker controls the device firmware: a supply-chain implant, a malicious update, or a backdoored build that passes Secure Boot because it was signed. The attacker also observes some of the outputs: relay traffic, the coordinator, a peer, or the blockchain. The goal is to recover a share, or the group key, while every signature keeps verifying, so that neither the host nor the coordinator notices anything.

**Anti-exfil only matters on a device with Secure Boot.** Secure Boot is an opt-in build overlay (`sdkconfig.defaults.secureboot`), and flash encryption is commented out even there [code]. Without Secure Boot, anyone with USB access can flash firmware that simply hands over the share. Without flash encryption, anyone with physical access can read the PIN-encrypted share from flash and brute-force the PIN offline (`main/storage_crypto.h` says so) [code]. Neither attacker needs a covert channel. The adversary above is the one that remains once the boot chain is locked: firmware that carries a valid signature but is not honest. The same reasoning bears on A′ in section 4: its premise is a compromised host, and a compromised host reflashes a device without Secure Boot outright **[analysis]**.

**What the device controls.** In FROST (Komlo and Goldberg, *FROST*, SAC 2020; RFC 9591, 2024) **[est]** participant `i` publishes `D_i = d_i·G` and `E_i = e_i·G`. Every participant then computes:

- the binding factor `ρ_i = H1(Y, H4(m), H5(commitment list), i)`
- the group commitment `R = Σ (D_j + ρ_j·E_j)`
- the challenge `c = H2(R, Y, m)`

Participant `i` replies with `z_i = d_i + ρ_i·e_i + λ_i·c·s_i`. In the BIP-340 ciphersuite, `frost-secp256k1-tr` also does two things **[code]**:

- If `R` has odd y, each signer negates `(d_i, e_i)` (`compute_signature_share` calls `negate_nonces`).
- If the group key has odd y, the key package is negated (`pre_sign` calls `into_even_y`). The BIP-32 tweak and the TapTweak are public.

The device chooses `(d_i, e_i)`. Everything else is public or fixed by its share, so `z_i` is a deterministic function of its nonces. The nonces are the only free parameter.

The channels below are ordered by severity **[analysis]**:

1. **Predictable nonces leak the whole share in one signature.** Suppose the firmware sets `d_i, e_i = PRF(K_att, session data)` instead of drawing them at random. Anyone who knows `K_att` and sees `z_i` and the signing package computes `s_i = (z_i − d_i − ρ_i·e_i) / (λ_i·c)`, then undoes the public negations and tweaks. This needs no grinding. Without `K_att`, the commitments look uniformly random. This is the classic kleptographic setting (Young and Yung, *The Dark Side of "Black-Box" Cryptography*, CRYPTO 1996, and *Kleptography*, EUROCRYPT 1997) **[est]**. On the hardware path, `z_i` is public on the relay. On KFP v2, every peer and the coordinator see it.
2. **When every signer runs the same compromised firmware, the chain alone is enough.** If all `t` signers in a session derive their nonces from `K_att`, then `k = Σ ±(d_j + ρ_j·e_j)` is known. The on-chain `(R, z)` then gives the tweaked group secret, and from it the group key. A fleet of identical devices is exactly this case.
3. **Commitment-only observers.** Suppose the observer sees `(D_i, E_i)` but not `z_i`. A SETUP-style construction can still hand the attacker the *next* session's nonces: for example, derive `d_{j+1}` from ECDH between `d_j` and the attacker's key. Channel 1 then completes the attack. Pure subliminal encoding in `D_i` and `E_i` costs about `2^b` base-point multiplications for `b` bits per point. That is slow on this core, but nothing bounds it.
4. **Aborts.** In round 2 the device sees `R` before it releases `z_i`. It can refuse unless `R` meets some predicate. The information is in *when* it aborts, not just whether: an abort after `k` clean sessions carries about `log2(k)` bits, and each abort the user acknowledges opens another use. The host sees every abort.
5. **Timing.** The device chooses how long each `frost_commit` and `frost_sign` takes, anywhere up to the 30 s session window (`SESSION_TIMEOUT_MS`), and it already sleeps for a firmware-chosen random 100 to 1000 µs on these paths (`ag_random_delay_us`) [code]. keep publishes each result as soon as the device returns it [code], so a relay reader sees the latency from event arrival times and `created_at`. Section 6 estimates the bandwidth.
6. **Other outputs.** See section 6.

**What FROST's structure does and does not do [analysis]:**

- The binding factor stops a party that sees the others' commitments from *controlling* the aggregate `R`, because each `ρ_j` covers everyone's commitments. That is what defeats the Drijvers and ROS attacks on concurrent sessions **[est]**. It does not stop a signer from biasing `R` by aborting, and it says nothing about whether a signer's own nonce is random.
- Channels 1 to 3 never steer `R`. They only need the device's own nonce to be predictable to the attacker, and FROST has no way to check whether a nonce was random. Hiding and binding do not prevent exfiltration.
- frost-core hedges `Nonce::new` with the share. That defends against a bad RNG, but a malicious firmware simply does not call it.

## 3. Prior art

### Sign-to-contract and anti-exfil for single-key signatures

- **Subliminal channels and wardens.** Simmons, *The Prisoners' Problem and the Subliminal Channel* (CRYPTO 1983), and Desmedt, *Abuses in Cryptography and How to Fight Them* (CRYPTO 1988), describe randomized signatures as covert channels and a warden that re-randomizes them **[est]**. Mironov and Stephens-Davidowitz, *Cryptographic Reverse Firewalls* (EUROCRYPT 2015), and Ateniese, Magri and Venturi, *Subversion-Resilient Signature Schemes* (CCS 2015), formalize the idea **[est]**. The anti-exfil host acts as a reverse firewall for the nonce.
- **Bitcoin anti-exfil.** Pieter Wuille's bitcoin-dev post (2020), "Overview of anti-covert-channel signing techniques", compares host-entropy constructions **[unverified: exact title and date]**.
- **secp256k1-zkp `ecdsa_s2c`.** This module provides ECDSA sign-to-contract and the anti-exfil protocol built on it **[est]**. The flow, as recalled **[unverified: step order and exact hash inputs]**, is:
  1. The host draws `ρ` and sends the commitment `H(ρ)`.
  2. The signer commits to its original nonce point `R0`. Its nonce derivation takes `H(ρ)` as input.
  3. The host reveals `ρ`.
  4. The signer signs with `k = k0 + H(R0 ‖ ρ)`.
  5. The host checks that `R = R0 + H(R0 ‖ ρ)·G` and that the signature verifies.

  The host commits first so that it cannot choose `ρ` after seeing `R0`. Because the signer derives `k0` deterministically, a host that revealed two different `ρ` against the same `R0` would get two signatures whose nonces differ by a known amount, which leaks the key **[analysis; consistent with the module's documentation as recalled, unverified wording]**. libwally-core exposes the protocol as `wally_ae_*` **[unverified: exact function names]**.
- **Blockstream Jade.** Jade runs this protocol for ECDSA inputs. The companion app supplies the entropy commitment and the reveal, and checks the signer commitment **[unverified]**. Whether Jade applies anti-exfil to Taproot/BIP-340 inputs is **[unverified]**.
- **BitBox02 "Anti-Klepto".** BitBox02 runs the same s2c-based protocol for ECDSA, with BitBoxApp as the host. It was announced by Shift Crypto around 2021 **[unverified: year and firmware version]**.
- **Schnorr sign-to-contract.** For BIP-340 the construction carries over: the final `R = R0 + t·G` must have even y, so the opening has to record `R0`'s parity. A schnorrsig s2c module was proposed for secp256k1-zkp **[unverified whether it was ever merged]**. BIP-340's `aux_rand` does *not* help here: the host cannot verify it, so a malicious signer simply ignores it **[est]**.

### Deterministic and verifiable nonces

- **MuSig-DN.** Nick, Ruffing, Seurin and Wuille, *MuSig-DN: Schnorr Multi-Signatures with Verifiably Deterministic Nonces*, ACM CCS 2020 **[est]**. Each signer derives its nonce from a PRF (Purify) and proves in zero knowledge, using Bulletproofs, that it did so. The motivation is safe *stateless* multisignatures. The proof also removes nonce freedom, which closes the nonce channel **[analysis]**. Reported costs are about a second to prove on a desktop and proofs of around 1 KB **[unverified: figures]**.
- **Stateless threshold Schnorr.** Garillot, Kondi, Mohassel and Nikolaenko, *Threshold Schnorr with Stateless Deterministic Signing from Standard Assumptions* (CRYPTO 2021) **[unverified: details]**. *Arctic: Lightweight and Stateless Threshold Schnorr Signatures* (ePrint 2024/466), probably by Komlo and Goldberg **[unverified: authors; whether its nonces are verifiable by others, and under what honest-majority assumption]**. Not to be confused with Chu, Gerhart, Ruffing and Schröder, *Practical Schnorr Threshold Signatures Without the Algebraic Group Model* (CRYPTO 2023) **[unverified]**.
- **MuSig2 and BIP-327.** BIP-327 allows deterministic nonces only for the last signer (`DeterministicSign`), because deterministic nonces are otherwise unsafe in multi-party Schnorr **[est]**. The same reasoning is why RFC 9591 requires fresh nonces **[est]**.

### FROST-specific anti-exfil

I know of no published, analyzed anti-exfil protocol for FROST or any other threshold Schnorr scheme **[unverified: absence]**. Re-randomized FROST (`frost-core`'s randomizer) randomizes the *key*, not the nonces, and is unrelated.

## 4. Candidate designs

### A. Host-supplied entropy, applied per participant inside round 1 (recommended)

The host here is keep, running on the machine the device is plugged into. It supplies the entropy and checks the result. The tweak is applied **in commitment space before round 1 leaves the host**, so the coordinator and the peers see an ordinary `SigningCommitments` and an ordinary `SignatureShare`.

```
host                                          device
h <- 32 fresh random bytes (new per frost_commit, never reused on retry)
C = SHA256_tag("keep/ae/commit", h)
frost_commit{..., ae_host_commitment: C} ---->
                                              (d, e) as today; store C and raw (D, E) with the session
                                  <---------- (D, E)   (raw, never published)
x = h ‖ session_id ‖ D ‖ E
t_d = SHA256_tag("keep/ae/tweak/d", x) mod n   -- two separate hashes,
t_e = SHA256_tag("keep/ae/tweak/e", x) mod n   -- each a full-width scalar
D' = D + t_d·G ;  E' = E + t_e·G
publish keep's own serialization of (D', E') over KFP / kind 21105
                ... coordinator builds SigningPackage with (D', E') ...
frost_sign{..., signing_package, ae_host_entropy: h} ---->
                                              check SHA256_tag("keep/ae/commit", h) == C, else refuse
                                              recompute (t_d, t_e); d' = d + t_d; e' = e + t_e
                                              from_nonces(d', e') -> (D', E')
                                              existing own-commitment check against the package
                                              round2::sign, self-check, wipe
                                  <---------- z_i
verify_signature_share(i, Y_i, z_i, package, Y)  -- pinned Y_i, Y; before forwarding
wipe h
forward keep's own serialization of the parsed z_i (never the device's hex)
```

The tweak must never be one SHA-256 output split into two 128-bit halves: given `d`, a 128-bit `t_d` falls to a kangaroo search in about `2^64` steps, and with it the share **[analysis]**. A single 64-byte expansion with wide reduction to two scalars would also do. `h` must be fresh for every `frost_commit`: if a retried commit reused it, the device would know the tweak and could grind `D'` to leak `b` bits for `2^b` work **[analysis]**. Re-encoding matters because hex letter case alone would carry about 24 bits per 32-byte value **[analysis]**.

**Who verifies what [analysis]:**

- **The host.** It computes `D'` and `E'` itself, so it never has to trust tweaked points from the device. This is the issue's "host checks the tweaked commitment", done by construction. Before releasing `z_i`, the host checks `z_i·G = ±(D' + ρ_i·E') + λ_i·c·(±Y_i)`, where the second sign is the even-y normalization of the group key (`pre_aggregate` → `PublicKeyPackage::into_even_y`), with frost-core's `verify_signature_share`. The `PublicKeyPackage` passed in must already carry the BIP-32 path and TapTweak, matching the device's `signer::spend_key`; verifying against the untweaked package rejects honest shares and pushes users to opt out. This check is the step that does the work:
  - The device's commitments were fixed before it knew `h`.
  - `Y_i` was fixed at keygen.
  - Together these leave exactly one valid `z_i`.

  Without the check, the device could return an arbitrary 32-byte `z_i`, for example its share encrypted to the attacker. The aggregate would fail, but the bytes would already be out. `Y_i` and `Y` must come from a `PublicKeyPackage` that keep pinned at import or keygen, never from the device at signing time. keep v0.16.0 already does this, independent of anti-exfil (keep#1299, fixed by keep#1301) **[code]**:
  - `PinnedShare::from_share` takes the identifier, `Y_i` and `Y` from keep's own key package, not from the device.
  - `PinnedShare::verify` rebuilds the package tweaked by the BIP-32 path and TapTweak (`spend_public_key_package`) and calls frost-core's `verify_signature_share` against it.
  - `round2` runs that check before it returns the share, and returns keep's own serialization of the parsed share (`share.serialize()`), not the device's hex. The commitment is likewise re-encoded by keep (`encode_commitment`).

  So today the host already refuses an invalid `z_i` before it leaves. What it cannot do without anti-exfil is tell a share built on attacker-known nonces from an honest one: both verify.
- **The device.** It checks the commitment opening `H_c(h) = C`. Its existing check that the package contains its own commitment, now the tweaked one, catches a host that published something else.

**Secrecy of `h` [analysis].** `h` has two separate requirements:

- **Unknown to the device until `(D, E)` are committed.** Otherwise the device grinds its nonces against the tweak.
- **Unknown to the attacker forever.** The effective nonce is `k_i = d + t_d + ρ_i(e + t_e)`. A device keyed with `K_att` lets the attacker know `d` and `e`, and `z_i` is public, so anyone who later learns `h` gets `t_d`, `t_e`, then `s_i = (z_i − k_i)/(λ_i·c)` (up to the public negations). A leak of `h` years later is a leak of the share.

Consequences: never log `h`; never store it at rest (this is one reason section 4 scopes kind-21106 pre-commitments out); wipe it after the share verifies; in A′, send `h_i` only over a confidential channel (on the plaintext 21105 path it would be published). "Honest host" below means: `h` is drawn from a sound RNG and is never readable by the attacker. A cloned VM snapshot or a weak host RNG breaks it.

**What it defends against [analysis]:**

- Covered: channels 1 to 3 in section 2, for every session where the host runs the protocol, including the case where every signer runs the same compromised firmware, provided each signer's host is honest in the sense above. Each participant's effective nonce becomes `d + t_d` with `t_d` uniform and unknown to the device when it committed, so the published `(D', E')` and the aggregate `R` are uniform whatever the device did.
- Remains: the abort and timing channels, and anything outside the FROST nonces (section 6).
- Not covered at all: a host that colludes with the device, leaks `h`, or draws it from a weak or cloned RNG.

**Why the host commits to `h` [analysis]:**

- **Not what stops the device here.** What stops device grinding is that `h` is revealed only at `frost_sign`, after `(D, E)` are fixed, and that the session's nonces are burned after one `frost_sign` [code]. This holds whatever the device does with its nonces; the commitment adds nothing to it.
- **Fixes the host's offsets.** Committing to `h` fixes the host's offsets before it sees `(D, E)`, so a malicious host cannot pick offsets adaptively. With `C` fixed first, unforgeability for an honest device reduces to plain FROST (sketch in section 8, question 3). For it to hold, the device must also refuse `h`, or any tweak, for a session committed without `C`; otherwise the host could pick offsets adaptively.
- **Required if nonces ever become deterministic or resumable.** That is the ECDSA s2c case above.

**Binding factor and even-y [analysis, checked against the crate source]:**

- **Binding factor.** `ρ_j` is computed over the commitment list in the package, which holds `(D', E')`. Every party computes the same `ρ_j`, `R` and `c` as in plain FROST. To the protocol, the tweaked pair is just this participant's commitment.
- **Even-y.** The crate's normalization runs inside `round2::sign` and `verify_share`, *after* the tweak:
  - If `R` has odd y, `compute_signature_share` negates `(d', e')`, and `verify_share` negates `D' + ρ_i·E'`. Both act on the tweaked values, so they stay consistent.
  - The group key's `into_even_y` negates the share, not the nonces, so it does not interact with the tweak.
- **The rule.** Tweak the raw nonces so that they match the published commitments. Never tweak the post-negation nonce or the aggregate `R`.
- **Per-participant parity.** It is irrelevant: ZF FROST never normalizes individual `D_i` or `E_i`. This is simpler than single-key Schnorr s2c, where the opening has to carry `R0`'s parity.
- **Tests.** The `lib.rs` fixture `group(min, max, odd)` already forces the group key's parity. The tests would also need to force `R`'s parity, which today is left to chance, by repeating the round until `R` has the wanted parity. Together that covers all four parity combinations.

**Interaction with frost-secp256k1-tr: no fork is needed [code].**

- `signer::nonces_from` already round-trips the nonces as bytes through `Nonce::deserialize` and `SigningNonces::from_nonces`. Both are public without the `internals` feature, and `from_nonces` recomputes the commitments.
- The tweak is a k256 `Scalar` addition on the two 32-byte halves before `from_nonces`. k256 is already a direct dependency, and its scalar arithmetic is the vendored branch-free version.
- The code would sit under `ftr_sign`, which `scripts/check-ct-branches.py` already walks, so the branch guard covers the new path with no root changes. Adding a new export instead would require adding it to the guard.
- `round1::commit` takes no extra input, so the commitment `C` is stored in the C session struct, not passed into the crate.

**Cost on the ESP32-S3 [analysis]:**

- Device: three tagged SHA-256 calls (the opening of `C` and one per tweak scalar) and two scalar additions. The tweak hash needs the raw `(D, E)` at `frost_sign`, but today `signing_session_t` keeps only the 64 nonce bytes and the commitments are a local in `frost_commit` [code]. Either store the raw 66 bytes in the session (recommended), which adds no point multiplications because `from_nonces` already does the two base-point multiplications the own-commitment check needs, or recompute `(D, E)` from the untweaked nonces at a cost of two more base-point multiplications. Either way the cost is small next to `round2::sign`.
- Host: two base-point multiplications and one share verification.
- RPC: one 32-byte field on each of the two existing calls, with no extra round trip.

**Changes needed:**

- **Device RPC.**
  - Add optional `ae_host_commitment` to `frost_commit` and `ae_host_entropy` to `frost_sign`.
  - Advertise a capability in `get_status`.
  - Fold `h` into the `package_hash` that the retry path compares, so a retry with a different `h` is refused rather than answered with the cached share. This is defense in depth and protocol hygiene, not a fix for a leak: only one `h` opens `C`, so a different `h` already fails the opening check, and replaying the cached `z_i` for the same `h` reveals nothing new **[analysis]**.
  - A session committed with `C` must refuse `frost_sign` without `h`, and a session committed without `C` must refuse `h`.
  - Old firmware fails closed: it ignores the fields, then refuses at the own-commitment check because the package holds `(D', E')`.
- **keep (host), already in v0.16.0** (keep#1301) **[code]**:
  - `Y_i` and `Y` pinned from keep's own key package (`PinnedShare`), never taken from the device at signing time.
  - Each share verified against the BIP-32/TapTweak-adjusted package before `round2` returns it.
  - Only keep's own re-serialization of the commitment and of `z_i` is published.
- **keep (host), still to do.**
  - Hardware signer path: fresh `h` per `frost_commit`, send `C`, compute `(D', E')` from the raw `(D, E)` and publish those instead, hold `h` in memory until round 2, send it with `frost_sign`, and wipe it after the share verifies. The existing verification then runs against a package holding `(D', E')` with no change.
  - The abort and timing policy in section 5.
  - That is a bounded change to one command path and the signer's two RPC calls, plus tests that force each parity combination **[analysis]**.
- **Nonce pre-commitment (kind 21106): out of scope for hardware.** keep v0.16.0 already refuses hardware pre-commitment, because protocol 2 firmware keeps nonces in RAM for one 30 s session bound to its message [code]. Anti-exfil would make it worse, not better: keep would have to store `h` at rest for every pre-published commitment, and `h` must stay secret forever (see "Secrecy of `h`"), so a later leak of keep's disk would give up the share to whoever holds the device's key. A does not cover 21106 **[analysis]**.
- **Coordinator, peers and KFP messages: none.** The commitment and share formats are unchanged, and no other party can tell whether a participant used anti-exfil.
- **Policy (optional).** A Warden policy flag could make the device refuse signing without anti-exfil. This adds little, because a malicious device ignores its own policy. Enforcement has to live on the host.

### A′. Entropy from the coordinator or the peers instead of the local host

Same construction, but the coordinator sends `C_i` in the sign request and `h_i` alongside the signing package, then checks each share. **[analysis]**

- **Changes:** new KFP message fields; the coordinator must verify each share before aggregating; and the coordinator has to receive the device's raw `(D, E)`, which the local host relays anyway. `h_i` may only travel over a confidential channel; on the plaintext 21105 path it would be published, and with it the share.
- **Benefit:** protection when the local host is compromised and the coordinator is honest. But a compromised host plus a compromised device can leak through the host directly, so the gain is small.
- **Joint entropy from all peers:** adds a round, so it is rejected.

**Not recommended.** It adds protocol churn for little added protection.

### B. Share verification without anti-exfil (status quo)

There are two layers today:

- **Host, on keep's hardware path (keep ≥ v0.16.0).** keep verifies each device share against its pinned, tweaked key package before the share leaves the host (section 4, "Who verifies what") [code]. An invalid share, such as a device sending its share encrypted to the attacker as 32 bytes of `z_i`, is refused and never published.
- **Coordinator.** It checks the final BIP-340 signature, and frost-core checks individual shares only when aggregation fails [analysis]. On paths without host verification, an invalid share has already been transmitted by the time it is caught.

Assessment **[analysis]**:

- **What it protects:** invalid shares, which covers faults and a device that sends garbage. On keep's hardware path they are now stopped at the host.
- **What it does not protect:** channels 1 to 3 all produce *valid* shares and a valid signature, so they pass both layers undetected. Verification checks that `z_i` is consistent with `(D, E)` and `Y_i`; it cannot check that the nonces behind `(D, E)` were random. That gap is the case for A.
- **Cost:** none beyond what keep already does.

The only mitigation available without protocol work is to mix signer types: include at least one signer that is not the same firmware and that draws honest randomness. This blocks channel 2 for chain-only observers. It does nothing against channels 1 and 3, because those observers see `z_i`.

### C. Deterministic, verifiable nonces (NIZK)

The device derives `(d, e) = PRF(s_i, session inputs)` and attaches a zero-knowledge proof that it did, in the style of MuSig-DN. Every verifier (host, coordinator, peers) checks the proof. **[analysis]**

**Strength:** it needs no trusted host entropy and no RNG at all. The nonce channel is closed for every observer, and anyone in the group can audit any participant.

**Problems in this system:**

- **No construction exists for FROST.** A FROST nonce must be fixed before round 1, so it can depend on the message and the session id but not on the other signers' commitments. Signing the same inputs with a different signer set and different commitments would then reuse `(d, e)` under a new `ρ` and `c`, which leaks the share. Uniqueness has to come from state, but the device's consumed-session ring is RAM-only and holds 64 entries [code], so it would no longer be stateless. Whether Arctic or Garillot et al. fit this two-round flow is **[unverified]**.
- **Cost on the ESP32-S3.**
  - Proving a Purify evaluation with Bulletproofs takes many large multi-scalar multiplications.
  - On a 240 MHz LX7 running branch-free software k256, a desktop cost of about one second would plausibly become minutes per signature. That is an order-of-magnitude estimate, not a measurement.
  - It would also need a few kilobytes of working RAM.
  - I know of no Rust implementation suitable for `no_std` **[unverified]**.
- **Protocol changes.** Every KFP commitment message would carry a proof of about 1 KB **[unverified: size]**, and every participant would need the verifier.

**Not recommended now.** Revisit if a FROST-native verifiable-nonce scheme with an implementation appears.

## 5. Recommendation

Adopt **A**:

- Local-host entropy, committed at `frost_commit` and revealed at `frost_sign`.
- The tweak is applied to the raw nonces before the crate sees them.
- The host computes the tweaked commitments itself and verifies `z_i` against its pinned `Y_i` before anything leaves the host.
- Make it fail-closed:
  - The host refuses devices that lack the capability, unless the user explicitly opts out.
  - The host counts as an abort every commit-time refusal, timeout (sessions expire after 30 s [code]), USB reset, and malformed or invalid share. It collapses the device's error codes (`"Signing refused (%d)"` [code]) to one bit and never forwards them.
  - Every abort alarms, not only those after a reveal: the host stops using the device until the user acknowledges. Commit-time refusals need this as much as round-2 aborts. When the device answers a peer's request, whether it committed is visible on the relay, and the firmware has plausible-looking refusals to hide behind (`"RNG health check failed, device in safe mode"`, `"No free session slots"` [code]), so a refusal that is only counted is about one bit per session for free. On keep's current initiator path `frost_commit` runs before anything is published, so a refusal there leaves no event on the relay; its only trace is when the user retries **[analysis]**. If alarming on every commit-time refusal proves unusable, the fallback is a small counted budget that the user acknowledges when it runs out; that leaves the channel open at about one bit per budgeted refusal, and SECURITY.md should say so rather than call it closed **[analysis]**.
  - Even with alarms, an abort carries about `log2(k)` bits when it comes after `k` clean sessions, and each acknowledgement allows another. The alarm bounds the rate by the user's patience, not to zero **[analysis]**.
  - Release on a fixed schedule. The host publishes the commitment and the share at fixed offsets from the start of each round (for example, the share exactly `T` after `frost_sign` was sent), never as soon as the device answers, and treats any response later than a tight bound as an abort. `T` and the bound should come from measured honest latency **[unverified: no measurement yet]**. This turns the timing channel into the abort channel, which the alarm already covers. Without it, a malicious device that varies its latency inside the 30 s window gets roughly one bit per call that a relay reader can see (a fast/slow split survives network jitter), and more if the reader resolves latency to the second, which `created_at` allows. At two calls per session that is a 256-bit share in roughly 100 to 200 sessions, with no abort and no alarm. On keep's current hardware path `frost_commit` runs before the sign request is published, so its latency has no public reference point and only the `frost_sign` call clearly counts; that roughly doubles the session count rather than closing the channel **[analysis]**.
- It costs almost nothing on the device and needs no fork of frost-secp256k1-tr.
- Coordinator and KFP messages are unchanged, so it can ship as a device-and-keep change without coordinating every participant.

Scope it honestly: A closes the *FROST-nonce* channel under an honest host, meaning `h` is drawn from a sound host RNG and is never readable by the attacker. It does not make the device covert-channel-free (section 6). SECURITY.md should say exactly that.

## 6. Other channels A does not close [code + analysis]

- **KFP announce proof (`kfp::announce_proof`).**
  - It is a BIP-340 signature by the **signing share**, with device-drawn `aux`. A malicious firmware picks its nonce freely, so one announce proof seen on a relay gives up the share (channel 1, single-key).
  - Not wired into `main/` today.
  - If it is wired in, it needs Schnorr anti-exfil of its own. That is the single-key s2c case and simpler than A, but the even-y opening needs care. Alternatively the host supplies the announce instead.
  - Setting `aux` to zero, as keep does, does not help: the host still cannot check the nonce.
- **NIP-44 sealing on the device (`kfp::seal`).**
  - Its 32-byte nonce travels in plaintext, which gives a direct channel to every relay reader. The device also chooses the plaintext and its padding, both of which the recipient sees.
  - The host cannot check either the nonce or the ciphertext, because it does not hold the conversation key.
  - A device that encrypts its own KFP traffic is unauditable by its host. This conflicts with keeping all transport secrets on the device, and the maintainers need to decide before device-side KFP goes further.
- **`kfp::sign_event`.** The `aux` for this BIP-340 signature is drawn on the device, so the same mechanism could leak the transport key. That key is SHA-256-derived from the share, so leaking it does not give up the share, but it does allow impersonation and reading the device's KFP traffic.
- **`export_share`.** The host supplies the passphrase, so it can re-derive the key and check the AES-GCM ciphertext against its pinned share. The free channels are the device-drawn salt and 12-byte GCM nonce [code]. The backup is the share itself, so this matters only if the export leaves the host.
- **Commit-time refusals, aborts, error strings and timing.** The device can refuse `frost_commit` as well as `frost_sign`, and it controls its latency on both. Their bandwidth depends entirely on the host policy **[analysis]**:
  - Today, with no policy: timing gives a relay reader about one bit per call, so a 256-bit share leaks in roughly 100 to 200 sessions (two calls each), or a few hundred on keep's current path where only `frost_sign` latency is observable. A counted but unalarmed commit-time refusal adds about one bit per session where the device answers a peer's request; on keep's initiator path it leaves only retry timing. On keep's hardware path a failed call publishes nothing, and the device's (sanitized) error text reaches only the local console [code], so error strings are a channel only if they are logged somewhere the attacker reads.
  - With section 5's policy (fixed release schedule, alarm on every abort): timing collapses into the abort channel, and each abort carries about `log2(k)` bits after `k` clean sessions, gated by a user acknowledgement each time.
  - Hosts can bound these, but cannot eliminate them.
- **Device-side DKG.** Not present today. If it is ever added, the device's DKG commitments and proofs of knowledge become another channel.

## 7. Dependence on the secp256k1-zkp migration (#129)

**Anti-exfil does not depend on #129 [code + analysis].**

- FROST signing no longer touches `secp256k1-frost` or secp256k1-zkp. Design A needs only k256 scalar addition and SHA-256, both already in `frost_tr`, plus frost-core on the keep side.
- secp256k1-zkp's anti-exfil module is ECDSA-only (`ecdsa_s2c`) as far as I know **[unverified: whether a Schnorr s2c module exists upstream]**. Even if a Schnorr module exists, it is single-signer and would not plug into ZF FROST's round structure.
- For this purpose, #129 is moot. The `secp256k1-frost` component is still built: `main/policy.c` uses it for policy-bundle BIP-340 verification, `main/self_test.c` uses it, and libwally depends on it [code]. Whether #129 has any remaining motivation is a separate decision.

## 8. Open questions for the maintainers

1. **Entropy source.** Is the local host (A) the right source, or does the threat model include a compromised host with an honest coordinator (A′)?
2. **Default.** Should anti-exfil be on by default, with fail-closed refusal of old firmware, or opt-in at first?
3. **Formal argument.** Do committed host offsets on an honest participant's commitments weaken FROST unforgeability? A reduction sketch **[analysis]**, with `H_c` the `"keep/ae/commit"` hash and `H_t` the pair of `"keep/ae/tweak/d"` and `"keep/ae/tweak/e"` hashes (both programmed): given an attacker `A` against the tweaked protocol, `B` runs `A`, extracts `h` from `A`'s queries to `H_c`, takes a plain-FROST commitment `(D*, E*)`, draws `t_d, t_e` at random, gives `A` the pair `D = D* − t_d·G`, `E = E* − t_e·G`, and programs `H_t(h, sid, D, E) := (t_d, t_e)`. The views are identical, so a concurrent ROS, Drijvers or Wagner attack on the tweaked signer is one on plain FROST. It needs: `C` fixed before `(D, E)` leave the device; the tweak a domain-separated random-oracle hash over all of `D ‖ E` and `h` with two independent full-width outputs; `H_c` and `H_t` domain-separated; single-use nonces (`signer.rs` wipes them before signing [code]); and the device refusing `h` for sessions without `C`. Plain-FROST security then comes from Bellare, Crites, Komlo, Maller, Tessaro and Zhu, and from Crites, Komlo and Maller **[unverified: exact titles and theorem conditions]**. Does this sketch need to be written out and reviewed before shipping?
4. **Hash inputs.** Proposed answer **[analysis]**: the reduction in question 3 does not need more inputs, because a fresh `(D, E)` already makes each hash input unique. Add the group key and the signer index anyway, for domain separation between groups and participants; the message adds little, since the device already binds it to the session at `frost_commit` [code]. The exact encoding and domain tags need to be fixed jointly with keep.
5. **Nonce pre-commitment (kind 21106).** Proposed answer: out of scope for hardware (section 4). keep v0.16.0 already refuses hardware pre-commitment because device sessions are RAM-only and last 30 s [code], and pre-commitment with anti-exfil would require storing `h` at rest, which turns a leak of keep's disk into a leak of the share. Is that acceptable?
6. **Abort policy.** Section 5 proposes an alarm on every abort, commit-time refusals and timeouts included, plus a fixed release schedule. Is that acceptable for usability, given USB resets and timeouts count as aborts, or is a small acknowledged budget needed, at the cost of leaving that channel open?
7. **Device-side KFP.** Should the announce proof and NIP-44 sealing stay on the device (unauditable, section 6) or move to the host? This choice bounds what anti-exfil can claim.
8. **Option C.** Is C worth tracking, given the cost estimate and the lack of a FROST construction?
