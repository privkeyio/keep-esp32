// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

#include "storage_crypto.h"
#include "error_codes.h"
#include "random_utils.h"
#include "crypto_asm.h"
#include "secure_element.h"
#include <mbedtls/gcm.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/sha256.h>
#include <stdbool.h>
#include <string.h>

#include "log_compat.h"

#ifdef ESP_PLATFORM
#include "esp_mac.h"
#include "esp_timer.h"
#include "nvs_flash.h"
#include "nvs.h"
static uint64_t get_time_ms(void) {
    return (uint64_t)(esp_timer_get_time() / 1000);
}
#else
#include <time.h>
static uint64_t get_time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
#endif

#define TAG            "storage_crypto"
#define DEVICE_ID_SIZE 6

#define PIN_MAX_ATTEMPTS      21
#define PIN_PBKDF2_ITERATIONS 100000
#define PIN_PBKDF2_SALT_LEN   16

#define NVS_NAMESPACE    "pin_rl"
#define NVS_KEY_STATE    "state"
#define NVS_KEY_VERIFIER "verifier"
#define NVS_KEY_SALT     "salt"
#define NVS_KEY_KDF_VER  "kdfver"

// Storage key derivation scheme. Persisted; absent means legacy (an existing
// device), so its shares stay decryptable. See [[kdf-version]].
#define KDF_VERSION_LEGACY 0
#define KDF_VERSION_PBKDF2 1

#define SE_SLOT_PIN_STATE 0
#define SE_SLOT_HMAC_KEY  1
#define HMAC_KEY_SIZE     32

typedef struct __attribute__((packed)) {
    uint8_t magic[4];
    uint8_t failed_attempts;
    uint64_t lockout_deadline;
    uint8_t bricked;
    uint8_t pending;
    uint8_t reserved[1];
} pin_state_t;

typedef struct __attribute__((packed)) {
    pin_state_t state;
    uint8_t hmac[32];
} pin_state_blob_t;

/* A stored state that fails its HMAC is not trusted as zero failures. It restarts at
 * the 15-minute tier: limited, but an accidental corruption does not brick. */
#define PIN_TAMPERED_ATTEMPTS 10

#define PIN_STATE_MAGIC "PIN\0"
#define PIN_STATE_SIZE  sizeof(pin_state_t)

static uint8_t storage_key[STORAGE_CRYPTO_KEY_SIZE];
static bool key_initialized = false;
static uint8_t pin_salt[PIN_PBKDF2_SALT_LEN];
static bool salt_initialized = false;

static pin_state_t pin_state;
static bool pin_state_loaded = false;
static bool se_available = false;

#ifdef UNIT_TEST
static uint8_t kdf_version_override = KDF_VERSION_LEGACY;
#endif

// Reads the persisted derivation-scheme marker. Absent (a device provisioned
// before the marker existed) resolves to legacy so its shares still decrypt.
static uint8_t get_kdf_version(void) {
#ifdef UNIT_TEST
    return kdf_version_override;
#elif defined(ESP_PLATFORM)
    uint8_t ver = KDF_VERSION_LEGACY;
    nvs_handle_t handle;
    if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &handle) == ESP_OK) {
        nvs_get_u8(handle, NVS_KEY_KDF_VER, &ver);
        nvs_close(handle);
    }
    return ver;
#else
    return KDF_VERSION_LEGACY;
#endif
}

static int get_device_id(uint8_t device_id[DEVICE_ID_SIZE]);

static int get_hmac_secret_key(uint8_t key_out[HMAC_KEY_SIZE]) {
    if (se_available) {
        uint8_t se_data[SE_SLOT_SIZE];
        if (se_read_slot(SE_SLOT_HMAC_KEY, se_data, sizeof(se_data)) == SE_OK) {
            bool key_set = false;
            for (size_t i = 0; i < HMAC_KEY_SIZE; i++) {
                if (se_data[i] != 0) {
                    key_set = true;
                    break;
                }
            }
            if (key_set) {
                memcpy(key_out, se_data, HMAC_KEY_SIZE);
                secure_memzero(se_data, sizeof(se_data));
                return 0;
            }
        }
        if (rng_fill_checked(key_out, HMAC_KEY_SIZE) != 0) {
            return -1;
        }
        uint8_t se_write_data[SE_SLOT_SIZE];
        memset(se_write_data, 0, sizeof(se_write_data));
        memcpy(se_write_data, key_out, HMAC_KEY_SIZE);
        se_write_slot(SE_SLOT_HMAC_KEY, se_write_data, sizeof(se_write_data));
        secure_memzero(se_write_data, sizeof(se_write_data));
        return 0;
    }

#ifdef ESP_PLATFORM
    uint8_t serial[SE_SERIAL_SIZE];
    uint8_t device_id[DEVICE_ID_SIZE];
    if (get_device_id(device_id) != 0) {
        return -1;
    }
    if (se_get_serial(serial) == SE_OK) {
        mbedtls_sha256_context ctx;
        mbedtls_sha256_init(&ctx);
        mbedtls_sha256_starts(&ctx, 0);
        mbedtls_sha256_update(&ctx, serial, SE_SERIAL_SIZE);
        mbedtls_sha256_update(&ctx, device_id, DEVICE_ID_SIZE);
        mbedtls_sha256_finish(&ctx, key_out);
        mbedtls_sha256_free(&ctx);
        secure_memzero(serial, sizeof(serial));
        secure_memzero(device_id, sizeof(device_id));
        return 0;
    }
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, device_id, DEVICE_ID_SIZE);
    mbedtls_sha256_finish(&ctx, key_out);
    mbedtls_sha256_free(&ctx);
    secure_memzero(device_id, sizeof(device_id));
    return 0;
#else
    uint8_t device_id[DEVICE_ID_SIZE];
    if (get_device_id(device_id) != 0) {
        return -1;
    }
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, device_id, DEVICE_ID_SIZE);
    mbedtls_sha256_finish(&ctx, key_out);
    mbedtls_sha256_free(&ctx);
    secure_memzero(device_id, sizeof(device_id));
    return 0;
#endif
}

static int compute_state_hmac(const pin_state_t *state, uint8_t hmac_out[32]) {
    uint8_t secret_key[HMAC_KEY_SIZE];
    if (get_hmac_secret_key(secret_key) != 0) {
        secure_memzero(secret_key, sizeof(secret_key));
        return -1;
    }

    // Library HMAC-SHA256 (identical output to the previous hand-rolled
    // ipad/opad, verified) so a crypto failure returns an error instead of a
    // valid-looking MAC over garbage.
    int ret = mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), secret_key,
                              HMAC_KEY_SIZE, (const uint8_t *)state, PIN_STATE_SIZE, hmac_out);
    secure_memzero(secret_key, sizeof(secret_key));
    return (ret == 0) ? 0 : -1;
}

static int pin_state_from_blob(const pin_state_blob_t *blob, pin_state_t *out) {
    uint8_t expected[32];
    int ok = memcmp(blob->state.magic, PIN_STATE_MAGIC, 4) == 0 &&
             compute_state_hmac(&blob->state, expected) == 0 &&
             secure_memcmp(expected, blob->hmac, 32) == 0;
    secure_memzero(expected, sizeof(expected));
    if (!ok) {
        return -1;
    }
    memcpy(out, &blob->state, sizeof(*out));
    return 0;
}

static uint32_t get_delay_ms(uint8_t attempts);
static int save_pin_state(void);
static int record_failure(void);

static void mark_pin_state_tampered(void) {
    pin_state.failed_attempts = PIN_TAMPERED_ATTEMPTS;
    pin_state.pending = 0;
    pin_state.lockout_deadline = get_time_ms() + get_delay_ms(PIN_TAMPERED_ATTEMPTS);
}

/* lockout_deadline is time since boot, so a deadline from before a reboot can lie far
 * in the new boot's future. Cap it at a full delay from now. */
static void clamp_lockout_deadline(void) {
    uint32_t delay_ms = get_delay_ms(pin_state.failed_attempts);
    if (pin_state.lockout_deadline == 0 || delay_ms == UINT32_MAX) {
        return;
    }
    uint64_t latest = get_time_ms() + delay_ms;
    if (pin_state.lockout_deadline > latest) {
        pin_state.lockout_deadline = latest;
    }
}

#define PIN_BLOB_NOT_FOUND 1

#ifdef ESP_PLATFORM
/* Returns 0 with the blob read, PIN_BLOB_NOT_FOUND, or -1 for any other result. */
static int pin_blob_read(pin_state_blob_t *blob) {
    nvs_handle_t handle;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &handle);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return PIN_BLOB_NOT_FOUND;
    }
    if (err != ESP_OK) {
        return -1;
    }
    size_t len = sizeof(*blob);
    err = nvs_get_blob(handle, NVS_KEY_STATE, blob, &len);
    nvs_close(handle);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return PIN_BLOB_NOT_FOUND;
    }
    return (err == ESP_OK && len == sizeof(*blob)) ? 0 : -1;
}

static int pin_blob_write(const pin_state_blob_t *blob) {
    nvs_handle_t handle;
    if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle) != ESP_OK) {
        return -1;
    }
    esp_err_t err = nvs_set_blob(handle, NVS_KEY_STATE, blob, sizeof(*blob));
    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }
    nvs_close(handle);
    return err == ESP_OK ? 0 : -1;
}
#else
/* Host builds keep the blob in memory so the same load and save logic runs in tests. */
static pin_state_blob_t host_pin_blob;
static int host_pin_blob_status = PIN_BLOB_NOT_FOUND;

static int pin_blob_read(pin_state_blob_t *blob) {
    if (host_pin_blob_status == 0) {
        memcpy(blob, &host_pin_blob, sizeof(*blob));
    }
    return host_pin_blob_status;
}

static int pin_blob_write(const pin_state_blob_t *blob) {
    memcpy(&host_pin_blob, blob, sizeof(*blob));
    host_pin_blob_status = 0;
    return 0;
}
#endif

static void load_pin_state(void) {
    if (pin_state_loaded) {
        return;
    }

    memcpy(pin_state.magic, PIN_STATE_MAGIC, 4);
    pin_state.failed_attempts = 0;
    pin_state.lockout_deadline = 0;
    pin_state.bricked = 0;
    pin_state.pending = 0;
    memset(pin_state.reserved, 0, sizeof(pin_state.reserved));

    if (se_init() == SE_OK && se_is_provisioned()) {
        se_available = true;
        uint8_t se_data[SE_SLOT_SIZE];
        if (se_read_slot(SE_SLOT_PIN_STATE, se_data, sizeof(se_data)) == SE_OK) {
            if (memcmp(se_data, PIN_STATE_MAGIC, 4) == 0) {
                memcpy(&pin_state, se_data, PIN_STATE_SIZE);
            }
        }
    } else {
        pin_state_blob_t blob;
        int ret = pin_blob_read(&blob);
        if (ret == 0) {
            if (pin_state_from_blob(&blob, &pin_state) != 0) {
                ESP_LOGE(TAG, "Stored PIN state fails its HMAC; restricting attempts");
                mark_pin_state_tampered();
            }
        } else if (ret != PIN_BLOB_NOT_FOUND) {
            ESP_LOGE(TAG, "Stored PIN state unreadable; restricting attempts");
            mark_pin_state_tampered();
        }
        secure_memzero(&blob, sizeof(blob));
    }

    pin_state_loaded = true;

    /* Set before a share is decrypted and cleared with the result, so a reset in
     * between still counts as a failed attempt. */
    if (pin_state.pending) {
        record_failure();
    }
    clamp_lockout_deadline();
}

static int save_pin_state(void) {
    if (se_available) {
        uint8_t se_data[SE_SLOT_SIZE];
        memset(se_data, 0, sizeof(se_data));
        memcpy(se_data, &pin_state, PIN_STATE_SIZE);
        return se_write_slot(SE_SLOT_PIN_STATE, se_data, sizeof(se_data)) == SE_OK ? 0 : -1;
    }
    pin_state_blob_t blob;
    memcpy(&blob.state, &pin_state, sizeof(blob.state));
    int ret = compute_state_hmac(&blob.state, blob.hmac) == 0 ? pin_blob_write(&blob) : -1;
    secure_memzero(&blob, sizeof(blob));
    return ret;
}

static int get_device_id(uint8_t device_id[DEVICE_ID_SIZE]) {
#ifdef ESP_PLATFORM
    return esp_read_mac(device_id, ESP_MAC_EFUSE_FACTORY) == ESP_OK ? 0 : -1;
#else
    FILE *fp = fopen("/etc/machine-id", "r");
    if (!fp) {
        ESP_LOGE(TAG, "Cannot read /etc/machine-id - device ID unavailable");
        return -1;
    }

    char buf[13] = {0};
    size_t bytes_read = fread(buf, 1, 12, fp);
    fclose(fp);

    if (bytes_read < 12) {
        ESP_LOGE(TAG, "Machine ID too short");
        return -1;
    }

    for (int i = 0; i < DEVICE_ID_SIZE; i++) {
        unsigned int val = 0;
        if (sscanf(buf + i * 2, "%2x", &val) != 1) {
            ESP_LOGE(TAG, "Invalid machine ID format");
            return -1;
        }
        device_id[i] = (uint8_t)val;
    }
    return 0;
#endif
}

static int init_or_load_salt(void) {
    if (salt_initialized) {
        return 0;
    }

#ifdef ESP_PLATFORM
    nvs_handle_t handle;
    if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle) == ESP_OK) {
        size_t salt_len = PIN_PBKDF2_SALT_LEN;
        if (nvs_get_blob(handle, NVS_KEY_SALT, pin_salt, &salt_len) == ESP_OK &&
            salt_len == PIN_PBKDF2_SALT_LEN) {
            salt_initialized = true;
            nvs_close(handle);
            return 0;
        }
        if (rng_fill_checked(pin_salt, PIN_PBKDF2_SALT_LEN) != 0) {
            nvs_close(handle);
            return -1;
        }
        nvs_set_blob(handle, NVS_KEY_SALT, pin_salt, PIN_PBKDF2_SALT_LEN);
        nvs_commit(handle);
        nvs_close(handle);
        salt_initialized = true;
        return 0;
    }
    return -1;
#else
    if (rng_fill_checked(pin_salt, PIN_PBKDF2_SALT_LEN) != 0) {
        return -1;
    }
    salt_initialized = true;
    return 0;
#endif
}

static const uint8_t HKDF_INFO[] = "share-encryption-key";

// Legacy (v0.2.0) key derivation. Kept byte-for-byte so shares written before
// PBKDF2 was introduced still decrypt. See derive_key() and [[kdf-version]].
static const uint8_t HKDF_SALT[] = "keep-esp32-share-storage-v1";

static int derive_key_legacy(const uint8_t *device_id, size_t device_id_len, const uint8_t *pin,
                             size_t pin_len, uint8_t *key_out) {
    uint8_t ikm[DEVICE_ID_SIZE + STORAGE_CRYPTO_MAX_PIN_LEN];
    size_t ikm_len = device_id_len;
    memcpy(ikm, device_id, device_id_len);
    if (pin && pin_len > 0) {
        size_t copy_len =
            pin_len < STORAGE_CRYPTO_MAX_PIN_LEN ? pin_len : STORAGE_CRYPTO_MAX_PIN_LEN;
        memcpy(ikm + device_id_len, pin, copy_len);
        ikm_len += copy_len;
    }
    int ret = mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), HKDF_SALT,
                           sizeof(HKDF_SALT) - 1, ikm, ikm_len, HKDF_INFO, sizeof(HKDF_INFO) - 1,
                           key_out, STORAGE_CRYPTO_KEY_SIZE);
    secure_memzero(ikm, sizeof(ikm));
    return (ret == 0) ? 0 : -1;
}

static int derive_key_pbkdf2(const uint8_t *device_id, size_t device_id_len, const uint8_t *pin,
                             size_t pin_len, uint8_t *key_out) {
    if (init_or_load_salt() != 0) {
        return -1;
    }

    uint8_t pbkdf2_salt[PIN_PBKDF2_SALT_LEN + DEVICE_ID_SIZE];
    memcpy(pbkdf2_salt, pin_salt, PIN_PBKDF2_SALT_LEN);
    memcpy(pbkdf2_salt + PIN_PBKDF2_SALT_LEN, device_id, device_id_len);

    uint8_t stretched[32];
    int ret = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, pin, pin_len, pbkdf2_salt,
                                            PIN_PBKDF2_SALT_LEN + device_id_len,
                                            PIN_PBKDF2_ITERATIONS, sizeof(stretched), stretched);
    secure_memzero(pbkdf2_salt, sizeof(pbkdf2_salt));

    if (ret != 0) {
        secure_memzero(stretched, sizeof(stretched));
        return -1;
    }

    ret = mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), NULL, 0, stretched,
                       sizeof(stretched), HKDF_INFO, sizeof(HKDF_INFO) - 1, key_out,
                       STORAGE_CRYPTO_KEY_SIZE);
    secure_memzero(stretched, sizeof(stretched));

    return (ret == 0) ? 0 : -1;
}

// [[kdf-version]] The active derivation is chosen by a persisted marker, default
// legacy so existing devices keep decrypting. PBKDF2 is staged but not yet
// activated at provisioning time (tracked separately); until then every device
// derives the proven legacy key.
static int derive_key(const uint8_t *device_id, size_t device_id_len, const uint8_t *pin,
                      size_t pin_len, uint8_t *key_out) {
    if (device_id_len > DEVICE_ID_SIZE || !pin || pin_len == 0) {
        return -1;
    }
    if (get_kdf_version() == KDF_VERSION_PBKDF2) {
        return derive_key_pbkdf2(device_id, device_id_len, pin, pin_len, key_out);
    }
    return derive_key_legacy(device_id, device_id_len, pin, pin_len, key_out);
}

static uint32_t get_delay_ms(uint8_t attempts) {
    if (attempts <= 3) {
        return 0;
    }
    if (attempts <= 6) {
        return 15 * 1000;
    }
    if (attempts <= 9) {
        return 60 * 1000;
    }
    if (attempts <= (PIN_MAX_ATTEMPTS - 1)) {
        return 15 * 60 * 1000;
    }
    return UINT32_MAX;
}

static void wipe_secrets(void) {
    secure_memzero(storage_key, sizeof(storage_key));
    key_initialized = false;

#ifdef ESP_PLATFORM
    nvs_handle_t handle;
    if (nvs_open("storage", NVS_READWRITE, &handle) == ESP_OK) {
        nvs_erase_all(handle);
        nvs_commit(handle);
        nvs_close(handle);
    }
#endif

    if (se_available) {
        uint8_t zeros[SE_SLOT_SIZE];
        memset(zeros, 0, sizeof(zeros));
        for (int i = 1; i < SE_SLOT_COUNT; i++) {
            se_write_slot(i, zeros, sizeof(zeros));
        }
    }
}

int storage_crypto_check_rate_limit(void) {
    load_pin_state();

    if (pin_state.bricked) {
        return ERR_PIN_BRICKED;
    }

    if (pin_state.failed_attempts >= PIN_MAX_ATTEMPTS) {
        return ERR_PIN_BRICKED;
    }

    uint32_t delay_ms = get_delay_ms(pin_state.failed_attempts);
    if (delay_ms == UINT32_MAX) {
        return ERR_PIN_BRICKED;
    }

    if (pin_state.lockout_deadline > 0) {
        uint64_t now = get_time_ms();
        if (now < pin_state.lockout_deadline) {
            return ERR_PIN_MUST_WAIT;
        }
    }

    return 0;
}

static int record_failure(void) {
    pin_state.pending = 0;
    if (pin_state.failed_attempts < UINT8_MAX) {
        pin_state.failed_attempts++;
    }

    if (pin_state.failed_attempts >= PIN_MAX_ATTEMPTS) {
        ESP_LOGE(TAG, "Max PIN attempts exceeded - wiping device");
        pin_state.bricked = 1;
        int ret = save_pin_state();
        wipe_secrets();
        return ret;
    }

    uint32_t delay_ms = get_delay_ms(pin_state.failed_attempts);
    if (delay_ms > 0 && delay_ms != UINT32_MAX) {
        pin_state.lockout_deadline = get_time_ms() + delay_ms;
        ESP_LOGW(TAG, "PIN attempt %d/%d - next attempt in %lu seconds", pin_state.failed_attempts,
                 PIN_MAX_ATTEMPTS, (unsigned long)(delay_ms / 1000));
    } else {
        pin_state.lockout_deadline = 0;
    }
    return save_pin_state();
}

int storage_crypto_begin_attempt(void) {
    load_pin_state();
    pin_state.pending = 1;
    return save_pin_state();
}

void storage_crypto_abandon_attempt(void) {
    load_pin_state();
    pin_state.pending = 0;
    save_pin_state();
}

int storage_crypto_record_attempt(bool success) {
    load_pin_state();

    if (!success) {
        return record_failure();
    }
    pin_state.pending = 0;
    pin_state.failed_attempts = 0;
    pin_state.lockout_deadline = 0;
    return save_pin_state();
}

uint8_t storage_crypto_get_attempts(void) {
    load_pin_state();
    return pin_state.failed_attempts;
}

uint8_t storage_crypto_get_max_attempts(void) {
    return PIN_MAX_ATTEMPTS;
}

uint32_t storage_crypto_get_delay_remaining(void) {
    load_pin_state();

    if (pin_state.bricked || pin_state.failed_attempts >= PIN_MAX_ATTEMPTS) {
        return UINT32_MAX;
    }

    if (pin_state.lockout_deadline == 0) {
        return 0;
    }

    uint64_t now = get_time_ms();
    if (now >= pin_state.lockout_deadline) {
        return 0;
    }
    return (uint32_t)(pin_state.lockout_deadline - now);
}

#ifdef ESP_PLATFORM
static bool pin_state_persistent = false;
#else
static bool pin_state_persistent = true;
#endif

void storage_crypto_set_pin_state_persistent(bool persistent) {
    pin_state_persistent = persistent;
}

bool storage_crypto_can_keep_verifier(void) {
    return pin_state_persistent;
}

bool storage_crypto_is_bricked(void) {
    load_pin_state();
    return pin_state.bricked != 0 || pin_state.failed_attempts >= PIN_MAX_ATTEMPTS;
}

int storage_crypto_init(const char *pin) {
    load_pin_state();

    /* Without a place to persist failures, a reboot would reset the attempt limit. */
    if (!se_available && !pin_state_persistent) {
        return ERR_PIN_NO_STATE;
    }

    if (pin_state.bricked || pin_state.failed_attempts >= PIN_MAX_ATTEMPTS) {
        return ERR_PIN_BRICKED;
    }

    int rate_limit = storage_crypto_check_rate_limit();
    if (rate_limit != 0) {
        return rate_limit;
    }

    size_t pin_len = pin ? strnlen(pin, STORAGE_CRYPTO_MAX_PIN_LEN + 1) : 0;
    if (pin_len == 0 || pin_len > STORAGE_CRYPTO_MAX_PIN_LEN) {
        storage_crypto_record_attempt(false);
        return ERR_PIN_INVALID;
    }

    uint8_t device_id[DEVICE_ID_SIZE];
    if (get_device_id(device_id) != 0) {
        return -1;
    }

    int ret = derive_key(device_id, sizeof(device_id), (const uint8_t *)pin, pin_len, storage_key);
    secure_memzero(device_id, sizeof(device_id));

    if (ret == 0) {
        key_initialized = true;
    }
    return ret;
}

/* Bound to the key derivation in use. Switching kdfver must rewrite the verifier in the
 * same step, or every correct PIN would then count as a failure. */
static const uint8_t PIN_VERIFIER_LABEL[] = "keep-pin-verifier-v1";

static int compute_verifier(uint8_t out[32]) {
    int ret = mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), storage_key,
                              STORAGE_CRYPTO_KEY_SIZE, PIN_VERIFIER_LABEL,
                              sizeof(PIN_VERIFIER_LABEL) - 1, out);
    return ret == 0 ? 0 : -1;
}

#ifdef ESP_PLATFORM
static int verifier_read(uint8_t out[32]) {
    nvs_handle_t handle;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &handle);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return STORAGE_CRYPTO_NO_VERIFIER;
    }
    if (err != ESP_OK) {
        return -1;
    }
    size_t len = 32;
    err = nvs_get_blob(handle, NVS_KEY_VERIFIER, out, &len);
    nvs_close(handle);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return STORAGE_CRYPTO_NO_VERIFIER;
    }
    return (err == ESP_OK && len == 32) ? 0 : -1;
}

static int verifier_write(const uint8_t v[32]) {
    nvs_handle_t handle;
    if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle) != ESP_OK) {
        return -1;
    }
    esp_err_t err = nvs_set_blob(handle, NVS_KEY_VERIFIER, v, 32);
    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }
    nvs_close(handle);
    return err == ESP_OK ? 0 : -1;
}
#else
static uint8_t host_verifier[32];
static bool host_verifier_set = false;

/* Fails like NVS does when it could not be initialized. */
static int verifier_read(uint8_t out[32]) {
    if (!pin_state_persistent) {
        return -1;
    }
    if (!host_verifier_set) {
        return STORAGE_CRYPTO_NO_VERIFIER;
    }
    memcpy(out, host_verifier, 32);
    return 0;
}

static int verifier_write(const uint8_t v[32]) {
    if (!pin_state_persistent) {
        return -1;
    }
    memcpy(host_verifier, v, 32);
    host_verifier_set = true;
    return 0;
}
#endif

int storage_crypto_check_verifier(void) {
    if (!key_initialized) {
        return -1;
    }
    /* Without NVS there is nowhere to keep a verifier; the PIN is proven against the
     * shares at every unlock instead, counted by the secure element. */
    if (!pin_state_persistent) {
        return STORAGE_CRYPTO_NO_VERIFIER;
    }
    uint8_t stored[32];
    int ret = verifier_read(stored);
    if (ret != 0) {
        secure_memzero(stored, sizeof(stored));
        return ret;
    }
    if (storage_crypto_begin_attempt() != 0) {
        secure_memzero(stored, sizeof(stored));
        return -1;
    }
    uint8_t computed[32];
    bool match = compute_verifier(computed) == 0 && ct_compare(computed, stored, 32) == 0;
    secure_memzero(computed, sizeof(computed));
    secure_memzero(stored, sizeof(stored));
    int saved = storage_crypto_record_attempt(match);
    if (!match) {
        return ERR_PIN_INVALID;
    }
    return saved == 0 ? 0 : -1;
}

int storage_crypto_store_verifier(void) {
    if (!key_initialized) {
        return -1;
    }
    if (!pin_state_persistent) {
        return 0;
    }
    uint8_t v[32];
    int ret = compute_verifier(v) == 0 ? verifier_write(v) : -1;
    secure_memzero(v, sizeof(v));
    return ret;
}

bool storage_crypto_is_initialized(void) {
    return key_initialized;
}

void storage_crypto_clear(void) {
    secure_memzero(storage_key, sizeof(storage_key));
    key_initialized = false;
}

static int gcm_init_with_key(mbedtls_gcm_context *gcm) {
    mbedtls_gcm_init(gcm);
    return mbedtls_gcm_setkey(gcm, MBEDTLS_CIPHER_ID_AES, storage_key, STORAGE_CRYPTO_KEY_SIZE * 8);
}

int storage_crypto_encrypt(const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad,
                           size_t aad_len, uint8_t nonce[STORAGE_CRYPTO_NONCE_SIZE],
                           uint8_t *ciphertext, uint8_t tag[STORAGE_CRYPTO_TAG_SIZE]) {
    KEEP_ASSERT(plaintext != NULL);
    KEEP_ASSERT(nonce != NULL);
    KEEP_ASSERT(ciphertext != NULL);
    KEEP_ASSERT(tag != NULL);
    KEEP_ASSERT(plaintext_len > 0);

    if (!key_initialized || !plaintext || !nonce || !ciphertext || !tag) {
        return -1;
    }
    if (aad_len > 0 && !aad) {
        return -1;
    }
    if (rng_fill_checked(nonce, STORAGE_CRYPTO_NONCE_SIZE) != 0) {
        return -1;
    }

    mbedtls_gcm_context gcm;
    if (gcm_init_with_key(&gcm) != 0) {
        mbedtls_gcm_free(&gcm);
        return -1;
    }

    int ret = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, plaintext_len, nonce,
                                        STORAGE_CRYPTO_NONCE_SIZE, aad, aad_len, plaintext,
                                        ciphertext, STORAGE_CRYPTO_TAG_SIZE, tag);
    mbedtls_gcm_free(&gcm);
    return (ret == 0) ? 0 : -1;
}

int storage_crypto_decrypt(const uint8_t *ciphertext, size_t ciphertext_len, const uint8_t *aad,
                           size_t aad_len, const uint8_t nonce[STORAGE_CRYPTO_NONCE_SIZE],
                           const uint8_t tag[STORAGE_CRYPTO_TAG_SIZE], uint8_t *plaintext) {
    KEEP_ASSERT(ciphertext != NULL);
    KEEP_ASSERT(nonce != NULL);
    KEEP_ASSERT(tag != NULL);
    KEEP_ASSERT(plaintext != NULL);
    KEEP_ASSERT(ciphertext_len > 0);

    if (!key_initialized || !ciphertext || !nonce || !tag || !plaintext) {
        return -1;
    }
    if (aad_len > 0 && !aad) {
        return -1;
    }

    mbedtls_gcm_context gcm;
    if (gcm_init_with_key(&gcm) != 0) {
        mbedtls_gcm_free(&gcm);
        return -1;
    }

    int ret =
        mbedtls_gcm_auth_decrypt(&gcm, ciphertext_len, nonce, STORAGE_CRYPTO_NONCE_SIZE, aad,
                                 aad_len, tag, STORAGE_CRYPTO_TAG_SIZE, ciphertext, plaintext);
    mbedtls_gcm_free(&gcm);
    /* Once auth_decrypt has run, the tag may have been compared, so every failure from it
     * reads as an authentication failure: -1 is kept for a decrypt that never started. */
    return (ret == 0) ? 0 : STORAGE_CRYPTO_ERR_AUTH;
}

#ifdef UNIT_TEST
void storage_crypto_reset_rate_limit(void) {
    memcpy(pin_state.magic, PIN_STATE_MAGIC, 4);
    pin_state.failed_attempts = 0;
    pin_state.lockout_deadline = 0;
    pin_state.bricked = 0;
    pin_state.pending = 0;
    memset(pin_state.reserved, 0, sizeof(pin_state.reserved));
    pin_state_loaded = true;
    salt_initialized = false;
    se_available = false;
}

void storage_crypto_set_attempts_for_test(uint8_t attempts) {
    load_pin_state();
    pin_state.failed_attempts = attempts;
    uint32_t delay_ms = get_delay_ms(attempts);
    if (delay_ms > 0 && delay_ms != UINT32_MAX) {
        pin_state.lockout_deadline = get_time_ms() + delay_ms;
    } else {
        pin_state.lockout_deadline = 0;
    }
}

void storage_crypto_set_bricked_for_test(bool bricked) {
    load_pin_state();
    pin_state.bricked = bricked ? 1 : 0;
}
#endif
