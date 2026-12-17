// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#define SECURE_ELEMENT_H
#define MOCK_SECURE_ELEMENT_H
#define SE_SLOT_COUNT  16
#define SE_SLOT_SIZE   72
#define SE_SERIAL_SIZE 9

typedef enum {
    SE_OK = 0,
    SE_ERR_INVALID_PARAM = -1,
    SE_ERR_NOT_PROVISIONED = -2,
    SE_ERR_COMM_FAIL = -3,
    SE_ERR_LOCKED = -4,
    SE_ERR_NOT_INITIALIZED = -5
} se_status_t;

static uint8_t mock_se_slots[SE_SLOT_COUNT][SE_SLOT_SIZE];
static bool mock_se_available = false;
static int mock_se_write_fail_after = -1;

se_status_t se_init(void) {
    if (mock_se_available) {
        return SE_OK;
    }
    return SE_ERR_NOT_PROVISIONED;
}

bool se_is_provisioned(void) {
    return mock_se_available;
}

se_status_t se_read_slot(uint8_t slot, uint8_t *data, size_t len) {
    if (!mock_se_available) {
        return SE_ERR_NOT_PROVISIONED;
    }
    if (slot >= SE_SLOT_COUNT || !data || len > SE_SLOT_SIZE) {
        return SE_ERR_INVALID_PARAM;
    }
    memcpy(data, mock_se_slots[slot], len);
    return SE_OK;
}

se_status_t se_write_slot(uint8_t slot, const uint8_t *data, size_t len) {
    if (!mock_se_available) {
        return SE_ERR_NOT_PROVISIONED;
    }
    if (slot >= SE_SLOT_COUNT || !data || len > SE_SLOT_SIZE) {
        return SE_ERR_INVALID_PARAM;
    }
    if (mock_se_write_fail_after >= 0 && mock_se_write_fail_after-- == 0) {
        return SE_ERR_COMM_FAIL;
    }
    memcpy(mock_se_slots[slot], data, len);
    return SE_OK;
}

se_status_t se_increment_counter(uint32_t *new_value) {
    (void)new_value;
    return SE_ERR_NOT_PROVISIONED;
}

se_status_t se_get_counter(uint32_t *value) {
    (void)value;
    return SE_ERR_NOT_PROVISIONED;
}

se_status_t se_get_serial(uint8_t serial[SE_SERIAL_SIZE]) {
    (void)serial;
    return SE_ERR_NOT_PROVISIONED;
}

#define UNIT_TEST 1

#define STORAGE_CRYPTO_H
#define STORAGE_CRYPTO_KEY_SIZE    32
#define STORAGE_CRYPTO_NONCE_SIZE  12
#define STORAGE_CRYPTO_TAG_SIZE    16
#define STORAGE_CRYPTO_MAX_PIN_LEN 64
#define STORAGE_CRYPTO_NO_VERIFIER 1
#define STORAGE_CRYPTO_ERR_AUTH    -2
#define STORAGE_CRYPTO_ERR_ENGINE  -3

#include "crypto_asm.h"
#include "random_utils.h"
#include "error_codes.h"

#include "storage_crypto.c"

#define TEST(name) printf("  TEST: %s\n", name)
#define PASS()     printf("    PASS\n")
#define FAIL(msg)                      \
    do {                               \
        printf("    FAIL: %s\n", msg); \
        return 1;                      \
    } while (0)

static void reset_test_state(void) {
    storage_crypto_reset_rate_limit();
    memset(mock_se_slots, 0, sizeof(mock_se_slots));
    mock_se_available = false;
    host_pin_blob_status = PIN_BLOB_NOT_FOUND;
    host_verifier_set = false;
}

static int test_initial_state(void) {
    TEST("initial state allows PIN attempts");
    reset_test_state();

    if (storage_crypto_check_rate_limit() != 0)
        FAIL("initial state should allow attempts");
    if (storage_crypto_get_attempts() != 0)
        FAIL("initial attempts should be 0");
    if (storage_crypto_is_bricked())
        FAIL("should not be bricked initially");

    PASS();
    return 0;
}

static int test_delay_schedule(void) {
    TEST("exponential delay schedule");
    reset_test_state();

    if (get_delay_ms(0) != 0)
        FAIL("0 attempts should have no delay");
    if (get_delay_ms(3) != 0)
        FAIL("3 attempts should have no delay");
    if (get_delay_ms(4) != 15000)
        FAIL("4 attempts should have 15s delay");
    if (get_delay_ms(6) != 15000)
        FAIL("6 attempts should have 15s delay");
    if (get_delay_ms(7) != 60000)
        FAIL("7 attempts should have 1min delay");
    if (get_delay_ms(9) != 60000)
        FAIL("9 attempts should have 1min delay");
    if (get_delay_ms(10) != 900000)
        FAIL("10 attempts should have 15min delay");
    if (get_delay_ms(12) != 900000)
        FAIL("12 attempts should have 15min delay");
    if (get_delay_ms(13) != 900000)
        FAIL("13 attempts should have 15min delay");
    if (get_delay_ms(20) != 900000)
        FAIL("20 attempts should have 15min delay");
    if (get_delay_ms(21) != UINT32_MAX)
        FAIL("21 attempts should return max delay (bricked)");

    PASS();
    return 0;
}

static int test_attempt_tracking(void) {
    TEST("failed attempt tracking");
    reset_test_state();

    storage_crypto_record_attempt(false);
    if (storage_crypto_get_attempts() != 1)
        FAIL("should have 1 attempt");

    storage_crypto_record_attempt(false);
    storage_crypto_record_attempt(false);
    if (storage_crypto_get_attempts() != 3)
        FAIL("should have 3 attempts");

    PASS();
    return 0;
}

static int test_success_resets_counter(void) {
    TEST("successful attempt resets counter");
    reset_test_state();

    for (int i = 0; i < 5; i++) {
        storage_crypto_record_attempt(false);
    }
    if (storage_crypto_get_attempts() != 5)
        FAIL("should have 5 attempts");

    storage_crypto_record_attempt(true);
    if (storage_crypto_get_attempts() != 0)
        FAIL("success should reset counter to 0");

    PASS();
    return 0;
}

static int test_bricking_after_max_attempts(void) {
    TEST("device bricks after max attempts");
    reset_test_state();

    for (int i = 0; i < 20; i++) {
        storage_crypto_record_attempt(false);
    }
    if (storage_crypto_is_bricked())
        FAIL("should not be bricked at 20 attempts");

    storage_crypto_record_attempt(false);
    if (!storage_crypto_is_bricked())
        FAIL("should be bricked at 21 attempts");

    PASS();
    return 0;
}

static int test_bricked_device_rejects_attempts(void) {
    TEST("bricked device rejects all PIN attempts");
    reset_test_state();

    storage_crypto_set_bricked_for_test(true);

    if (storage_crypto_check_rate_limit() != ERR_PIN_BRICKED)
        FAIL("bricked device should return ERR_PIN_BRICKED");
    if (storage_crypto_init("1234") != ERR_PIN_BRICKED)
        FAIL("bricked device should reject PIN init");

    PASS();
    return 0;
}

static int test_max_attempts_getter(void) {
    TEST("max attempts getter returns correct value");
    reset_test_state();

    if (storage_crypto_get_max_attempts() != 21)
        FAIL("max attempts should be 21");

    PASS();
    return 0;
}

static int test_delay_remaining(void) {
    TEST("delay remaining calculation");
    reset_test_state();

    storage_crypto_set_attempts_for_test(5);

    uint32_t delay = storage_crypto_get_delay_remaining();
    if (delay == 0)
        FAIL("should have delay remaining after 5 failed attempts");
    if (delay > 15000)
        FAIL("delay should not exceed 15s for 5 attempts");

    PASS();
    return 0;
}

static int test_se_persistence(void) {
    TEST("SE-based state persistence");
    reset_test_state();
    mock_se_available = true;
    pin_state_loaded = false;

    storage_crypto_record_attempt(false);
    storage_crypto_record_attempt(false);

    if (memcmp(mock_se_slots[0], "PIN", 3) != 0)
        FAIL("SE slot should contain PIN magic");

    PASS();
    return 0;
}

static int test_pbkdf2_key_derivation(void) {
    TEST("PBKDF2 key derivation completes");
    reset_test_state();
    salt_initialized = false;
    kdf_version_override = KDF_VERSION_PBKDF2;

    uint8_t device_id[6] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    uint8_t key[32];

    int ret = derive_key(device_id, sizeof(device_id), (const uint8_t *)"testpin", 7, key);
    kdf_version_override = KDF_VERSION_LEGACY;
    if (ret != 0)
        FAIL("PBKDF2 key derivation should succeed");

    PASS();
    return 0;
}

// Migration guard: the default (legacy) derivation must stay byte-for-byte
// identical to the v0.2.0 scheme, or existing devices' shares stop decrypting.
static int test_legacy_derivation_is_stable(void) {
    TEST("legacy key derivation matches v0.2.0");
    reset_test_state();
    kdf_version_override = KDF_VERSION_LEGACY;

    uint8_t device_id[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    uint8_t key[32];
    if (derive_key(device_id, sizeof(device_id), (const uint8_t *)"1234", 4, key) != 0)
        FAIL("legacy derivation should succeed");

    // Independently recomputed golden vector: HKDF-SHA256(
    //   salt="keep-esp32-share-storage-v1", ikm=device_id||"1234",
    //   info="share-encryption-key").
    uint8_t expected[32];
    mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                 (const uint8_t *)"keep-esp32-share-storage-v1", 27,
                 (const uint8_t *)"\x11\x22\x33\x44\x55\x66"
                                  "1234",
                 10, (const uint8_t *)"share-encryption-key", 20, expected, 32);
    if (memcmp(key, expected, 32) != 0)
        FAIL("legacy key drifted from v0.2.0 derivation");

    PASS();
    return 0;
}

// The KDF-version marker must actually switch derivations, so a device on one
// scheme never silently produces the other's key.
static int test_kdf_marker_switches_derivation(void) {
    TEST("KDF marker selects derivation");
    reset_test_state();

    uint8_t device_id[6] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    uint8_t legacy_key[32], pbkdf2_key[32];

    kdf_version_override = KDF_VERSION_LEGACY;
    if (derive_key(device_id, sizeof(device_id), (const uint8_t *)"testpin", 7, legacy_key) != 0)
        FAIL("legacy derivation should succeed");

    salt_initialized = false;
    kdf_version_override = KDF_VERSION_PBKDF2;
    if (derive_key(device_id, sizeof(device_id), (const uint8_t *)"testpin", 7, pbkdf2_key) != 0)
        FAIL("pbkdf2 derivation should succeed");
    kdf_version_override = KDF_VERSION_LEGACY;

    if (memcmp(legacy_key, pbkdf2_key, 32) == 0)
        FAIL("legacy and pbkdf2 must produce different keys");

    PASS();
    return 0;
}

static int test_hmac_tamper_detection(void) {
    TEST("HMAC detects state tampering");
    reset_test_state();

    pin_state_t state1, state2;
    memcpy(state1.magic, "PIN\0", 4);
    state1.failed_attempts = 5;
    state1.lockout_deadline = 12345;
    state1.bricked = 0;
    state1.pending = 0;
    memset(state1.reserved, 0, sizeof(state1.reserved));

    memcpy(&state2, &state1, sizeof(state1));
    state2.failed_attempts = 0;

    uint8_t hmac1[32], hmac2[32];

    if (compute_state_hmac(&state1, hmac1) != 0)
        FAIL("compute_state_hmac should succeed for state1");
    if (compute_state_hmac(&state2, hmac2) != 0)
        FAIL("compute_state_hmac should succeed for state2");

    if (memcmp(hmac1, hmac2, 32) == 0)
        FAIL("different states should produce different HMACs");

    PASS();
    return 0;
}

static int test_attempt_overflow_protection(void) {
    TEST("attempt counter overflow protection");
    reset_test_state();

    pin_state.failed_attempts = 254;
    pin_state_loaded = true;

    storage_crypto_record_attempt(false);
    if (pin_state.failed_attempts != 255)
        FAIL("should increment to 255");

    storage_crypto_record_attempt(false);
    if (pin_state.failed_attempts != 255)
        FAIL("should stay at 255 (no overflow)");

    PASS();
    return 0;
}

static int test_unlock_refused_without_persistent_state(void) {
    TEST("unlock is refused when neither NVS nor a secure element can hold PIN state");
    reset_test_state();
    pin_state_loaded = false;
    storage_crypto_set_pin_state_persistent(false);
    int ret = storage_crypto_init("1234");
    uint8_t attempts = pin_state.failed_attempts;
    storage_crypto_set_pin_state_persistent(true);
    storage_crypto_clear();
    if (ret != ERR_PIN_NO_STATE)
        FAIL("expected ERR_PIN_NO_STATE");
    if (attempts != 0)
        FAIL("refusal must not count as an attempt");

    reset_test_state();
    mock_se_available = true;
    pin_state_loaded = false;
    storage_crypto_set_pin_state_persistent(false);
    ret = storage_crypto_init("1234");
    storage_crypto_set_pin_state_persistent(true);
    storage_crypto_clear();
    if (ret == ERR_PIN_NO_STATE)
        FAIL("a secure element holds the state, so unlock must not be refused");

    reset_test_state();
    pin_state_loaded = false;
    ret = storage_crypto_init("1234");
    storage_crypto_clear();
    if (ret != 0)
        FAIL("with persistent state unlock should proceed");
    PASS();
    return 0;
}

static void simulate_reboot(void) {
    pin_state_loaded = false;
    se_available = false;
}

static int test_pending_attempt_survives_reset(void) {
    TEST("a reset between begin_attempt and the result counts as a failed attempt");
    reset_test_state();
    mock_se_available = true;
    pin_state_loaded = false;
    if (storage_crypto_begin_attempt() != 0)
        FAIL("begin_attempt failed");
    simulate_reboot();
    if (storage_crypto_get_attempts() != 1)
        FAIL("the interrupted attempt was not counted");
    simulate_reboot();
    if (storage_crypto_get_attempts() != 1)
        FAIL("the pending mark was not cleared once counted");
    PASS();
    return 0;
}

static int test_unsaved_success_reported(void) {
    TEST("a success that cannot be saved is reported and still counts after a reset");
    reset_test_state();
    mock_se_available = true;
    pin_state_loaded = false;
    if (storage_crypto_begin_attempt() != 0)
        FAIL("begin_attempt failed");
    mock_se_write_fail_after = 0;
    int ret = storage_crypto_record_attempt(true);
    mock_se_write_fail_after = -1;
    if (ret == 0)
        FAIL("a failed save was reported as success");
    simulate_reboot();
    if (storage_crypto_get_attempts() != 1)
        FAIL("the pending attempt must count once the state is reread");
    PASS();
    return 0;
}

static int test_pending_cleared_by_result(void) {
    TEST("a completed attempt clears the pending mark");
    reset_test_state();
    mock_se_available = true;
    pin_state_loaded = false;
    storage_crypto_begin_attempt();
    storage_crypto_record_attempt(true);
    simulate_reboot();
    if (storage_crypto_get_attempts() != 0)
        FAIL("success left a failure behind");
    storage_crypto_begin_attempt();
    storage_crypto_record_attempt(false);
    simulate_reboot();
    if (storage_crypto_get_attempts() != 1)
        FAIL("a failure was counted twice or not at all");
    PASS();
    return 0;
}

static int test_abandoned_attempt_not_counted(void) {
    TEST("an abandoned attempt clears the pending mark without counting");
    reset_test_state();
    mock_se_available = true;
    pin_state_loaded = false;
    storage_crypto_begin_attempt();
    storage_crypto_abandon_attempt();
    simulate_reboot();
    if (storage_crypto_get_attempts() != 0)
        FAIL("an abandoned attempt was counted");
    PASS();
    return 0;
}

static int test_correct_pin_on_last_attempt(void) {
    TEST("the right PIN on the last allowed attempt does not brick");
    reset_test_state();
    storage_crypto_set_attempts_for_test(PIN_MAX_ATTEMPTS - 1);
    pin_state.lockout_deadline = 0;
    storage_crypto_begin_attempt();
    storage_crypto_record_attempt(true);
    if (storage_crypto_is_bricked() || storage_crypto_get_attempts() != 0)
        FAIL("bricked or not reset by a correct PIN");
    PASS();
    return 0;
}

static int test_lockout_clamped_after_reboot(void) {
    TEST("a lockout deadline from before a reboot is capped at one delay");
    reset_test_state();
    mock_se_available = true;
    pin_state_loaded = false;
    storage_crypto_set_attempts_for_test(10);
    pin_state.lockout_deadline = get_time_ms() + 30ULL * 24 * 3600 * 1000;
    save_pin_state();
    simulate_reboot();
    uint32_t remaining = storage_crypto_get_delay_remaining();
    if (remaining == 0 || remaining > get_delay_ms(10))
        FAIL("deadline not clamped to a single delay");
    PASS();
    return 0;
}

static int test_state_blob_hmac(void) {
    TEST("a stored state blob is accepted only with its magic and a matching HMAC");
    pin_state_blob_t blob;
    memset(&blob, 0, sizeof(blob));
    memcpy(blob.state.magic, PIN_STATE_MAGIC, 4);
    blob.state.failed_attempts = 7;
    if (compute_state_hmac(&blob.state, blob.hmac) != 0)
        FAIL("hmac failed");
    pin_state_t out;
    if (pin_state_from_blob(&blob, &out) != 0 || out.failed_attempts != 7)
        FAIL("valid blob rejected");
    blob.state.failed_attempts = 0;
    if (pin_state_from_blob(&blob, &out) == 0)
        FAIL("a reset counter with the old HMAC was accepted");
    blob.state.failed_attempts = 7;
    blob.state.magic[0] ^= 1;
    if (pin_state_from_blob(&blob, &out) == 0)
        FAIL("wrong magic accepted");
    PASS();
    return 0;
}

static int test_nvs_blob_paths(void) {
    TEST("the stored PIN blob: round trip, tampered, unreadable and absent");
    reset_test_state();
    pin_state_loaded = false;
    storage_crypto_record_attempt(false);
    storage_crypto_record_attempt(false);
    simulate_reboot();
    if (storage_crypto_get_attempts() != 2)
        FAIL("failures did not survive a reboot through the blob");

    host_pin_blob.hmac[0] ^= 1;
    simulate_reboot();
    if (storage_crypto_get_attempts() != PIN_TAMPERED_ATTEMPTS ||
        storage_crypto_get_delay_remaining() == 0)
        FAIL("a blob failing its HMAC was not treated as tampered");

    host_pin_blob_status = -1;
    simulate_reboot();
    if (storage_crypto_get_attempts() != PIN_TAMPERED_ATTEMPTS)
        FAIL("an unreadable blob was not treated as tampered");

    host_pin_blob_status = PIN_BLOB_NOT_FOUND;
    simulate_reboot();
    if (storage_crypto_get_attempts() != 0)
        FAIL("an absent blob should start from zero");
    PASS();
    return 0;
}

static int test_unlock_verifier(void) {
    TEST("the PIN verifier: absent is not counted, a match resets, a mismatch counts");
    reset_test_state();
    pin_state_loaded = false;
    if (storage_crypto_init("1234") != 0)
        FAIL("init failed");
    if (storage_crypto_check_verifier() != STORAGE_CRYPTO_NO_VERIFIER)
        FAIL("expected no verifier");
    if (storage_crypto_get_attempts() != 0)
        FAIL("checking for a verifier that does not exist counted an attempt");
    if (storage_crypto_store_verifier() != 0)
        FAIL("store failed");
    storage_crypto_record_attempt(false);
    if (storage_crypto_check_verifier() != 0)
        FAIL("the right PIN did not match");
    if (storage_crypto_get_attempts() != 0)
        FAIL("a match did not reset the counter");
    storage_crypto_clear();
    if (storage_crypto_init("9999") != 0)
        FAIL("init with another PIN failed");
    if (storage_crypto_check_verifier() != ERR_PIN_INVALID)
        FAIL("a wrong PIN matched");
    if (storage_crypto_get_attempts() != 1)
        FAIL("a wrong PIN was not counted");
    storage_crypto_clear();

    reset_test_state();
    mock_se_available = true;
    pin_state_loaded = false;
    storage_crypto_set_pin_state_persistent(false);
    if (storage_crypto_init("1234") != 0)
        FAIL("a secure element device without NVS should still unlock");
    int no_nvs_check = storage_crypto_check_verifier();
    int no_nvs_store = storage_crypto_store_verifier();
    bool stored = host_verifier_set;
    storage_crypto_set_pin_state_persistent(true);
    storage_crypto_clear();
    if (no_nvs_check != STORAGE_CRYPTO_NO_VERIFIER || no_nvs_store != 0 || stored)
        FAIL("without NVS there is no verifier to check or store");

    reset_test_state();
    mock_se_available = true;
    pin_state_loaded = false;
    if (storage_crypto_init("1234") != 0 || storage_crypto_store_verifier() != 0)
        FAIL("setup failed");
    mock_se_write_fail_after = 1;
    int unsaved = storage_crypto_check_verifier();
    mock_se_write_fail_after = -1;
    storage_crypto_clear();
    if (unsaved != -1)
        FAIL("a match whose result cannot be saved must be a storage error");
    PASS();
    return 0;
}

static int test_decrypt_tamper_is_auth_failure(void) {
    TEST("a tampered tag is an authentication failure, an engine error is not, and no key "
         "means the decrypt never ran");
    reset_test_state();
    pin_state_loaded = false;
    if (storage_crypto_init("1234") != 0)
        FAIL("init failed");
    const uint8_t plain[24] = "frost share placeholder";
    const uint8_t aad[4] = {1, 2, 3, 4};
    uint8_t nonce[STORAGE_CRYPTO_NONCE_SIZE];
    uint8_t tag[STORAGE_CRYPTO_TAG_SIZE];
    uint8_t ct[sizeof(plain)];
    uint8_t out[sizeof(plain)];
    if (storage_crypto_encrypt(plain, sizeof(plain), aad, sizeof(aad), nonce, ct, tag) != 0)
        FAIL("encrypt failed");
    if (storage_crypto_decrypt(ct, sizeof(ct), aad, sizeof(aad), nonce, tag, out) != 0 ||
        memcmp(out, plain, sizeof(plain)) != 0)
        FAIL("round trip failed");
    tag[0] ^= 0x01;
    int tampered = storage_crypto_decrypt(ct, sizeof(ct), aad, sizeof(aad), nonce, tag, out);
    tag[0] ^= 0x01;
    ct[0] ^= 0x80;
    int damaged = storage_crypto_decrypt(ct, sizeof(ct), aad, sizeof(aad), nonce, tag, out);
    ct[0] ^= 0x80;
    storage_crypto_clear();
    int no_key = storage_crypto_decrypt(ct, sizeof(ct), aad, sizeof(aad), nonce, tag, out);
    if (tampered != STORAGE_CRYPTO_ERR_AUTH || damaged != STORAGE_CRYPTO_ERR_AUTH)
        FAIL("a tag mismatch must read as an authentication failure");
    if (no_key != -1)
        FAIL("a decrypt with no key must read as never run");
    if (storage_crypto_init("1234") != 0)
        FAIL("init failed");
    uint8_t overlap[sizeof(ct) + 1];
    memcpy(overlap, ct, sizeof(ct));
    int engine =
        storage_crypto_decrypt(overlap, sizeof(ct), aad, sizeof(aad), nonce, tag, overlap + 1);
    storage_crypto_clear();
    if (engine != STORAGE_CRYPTO_ERR_ENGINE)
        FAIL("a decrypt the engine rejects must not read as an authentication failure");
    PASS();
    return 0;
}

int main(void) {
    printf("\n=== PIN Attempt Limiting Tests ===\n\n");

    int failures = 0;
    failures += test_initial_state();
    failures += test_decrypt_tamper_is_auth_failure();
    failures += test_delay_schedule();
    failures += test_attempt_tracking();
    failures += test_success_resets_counter();
    failures += test_bricking_after_max_attempts();
    failures += test_bricked_device_rejects_attempts();
    failures += test_max_attempts_getter();
    failures += test_delay_remaining();
    failures += test_se_persistence();
    failures += test_pbkdf2_key_derivation();
    failures += test_legacy_derivation_is_stable();
    failures += test_kdf_marker_switches_derivation();
    failures += test_hmac_tamper_detection();
    failures += test_attempt_overflow_protection();
    failures += test_unlock_refused_without_persistent_state();
    failures += test_pending_attempt_survives_reset();
    failures += test_pending_cleared_by_result();
    failures += test_abandoned_attempt_not_counted();
    failures += test_unsaved_success_reported();
    failures += test_correct_pin_on_last_attempt();
    failures += test_lockout_clamped_after_reboot();
    failures += test_state_blob_hmac();
    failures += test_nvs_blob_paths();
    failures += test_unlock_verifier();

    printf("\n");
    if (failures == 0) {
        printf("=== All tests passed ===\n\n");
        return 0;
    } else {
        printf("=== %d test(s) failed ===\n\n", failures);
        return 1;
    }
}
