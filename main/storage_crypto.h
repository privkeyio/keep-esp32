// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

#ifndef STORAGE_CRYPTO_H
#define STORAGE_CRYPTO_H

// PIN attempt limiting and key stretching for share storage.
//
// Threat-model note: this is a best-effort *online* brute-force limiter. Without
// a provisioned secure element (or eFUSE-backed secret + secure boot + flash
// encryption), the attempt counter, its HMAC key, and the storage key all live
// in flash the attacker controls, so an attacker with flash read/write can reset
// the counter or brute-force the PIN offline. It is NOT a defense against a
// physical attacker with flash access. Hardening that requires a hardware root
// of trust is tracked separately.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define STORAGE_CRYPTO_KEY_SIZE    32
#define STORAGE_CRYPTO_NONCE_SIZE  12
#define STORAGE_CRYPTO_TAG_SIZE    16
#define STORAGE_CRYPTO_MAX_PIN_LEN 64

int storage_crypto_init(const char *pin);
bool storage_crypto_is_initialized(void);
void storage_crypto_clear(void);

int storage_crypto_check_rate_limit(void);
int storage_crypto_begin_attempt(void);
/* Ends a begun attempt without counting it, for a check that could not be completed. */
void storage_crypto_abandon_attempt(void);
bool storage_crypto_can_keep_verifier(void);

#define STORAGE_CRYPTO_NO_VERIFIER 1

/* Checks the unlocked key against the stored PIN verifier as a counted attempt.
 * Returns 0 on a match, ERR_PIN_INVALID on a mismatch, STORAGE_CRYPTO_NO_VERIFIER when
 * none is stored yet, or -1 on a storage error. */
int storage_crypto_check_verifier(void);
int storage_crypto_store_verifier(void);
int storage_crypto_record_attempt(bool success);

uint8_t storage_crypto_get_attempts(void);
uint8_t storage_crypto_get_max_attempts(void);
uint32_t storage_crypto_get_delay_remaining(void);
bool storage_crypto_is_bricked(void);
void storage_crypto_set_pin_state_persistent(bool persistent);

int storage_crypto_encrypt(const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad,
                           size_t aad_len, uint8_t nonce[STORAGE_CRYPTO_NONCE_SIZE],
                           uint8_t *ciphertext, uint8_t tag[STORAGE_CRYPTO_TAG_SIZE]);

#define STORAGE_CRYPTO_ERR_AUTH   -2
#define STORAGE_CRYPTO_ERR_ENGINE -3
/* 0; STORAGE_CRYPTO_ERR_AUTH when the tag does not match (wrong key or damaged data);
 * STORAGE_CRYPTO_ERR_ENGINE when the decrypt started but failed for any other reason, which
 * proves nothing about the data; or -1 when the decrypt never started (no key, bad
 * arguments, or the cipher could not be set up). A PIN check counts AUTH, ENGINE and any
 * other negative value as a refusal; a path that erases data acts only on exactly AUTH. */
int storage_crypto_decrypt(const uint8_t *ciphertext, size_t ciphertext_len, const uint8_t *aad,
                           size_t aad_len, const uint8_t nonce[STORAGE_CRYPTO_NONCE_SIZE],
                           const uint8_t tag[STORAGE_CRYPTO_TAG_SIZE], uint8_t *plaintext);

#ifdef UNIT_TEST
void storage_crypto_reset_rate_limit(void);
void storage_crypto_set_attempts_for_test(uint8_t attempts);
void storage_crypto_set_bricked_for_test(bool bricked);
#endif

#endif
