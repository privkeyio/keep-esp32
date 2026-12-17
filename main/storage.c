// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

#include "storage.h"
#include "storage_internal.h"
#include "storage_crypto.h"
#include "hex_utils.h"
#include "crypto_asm.h"
#include "esp_partition.h"
#include "esp_log.h"
#include <string.h>
#include <ctype.h>

#define TAG            "storage"
#define PARTITION_NAME "storage"
#define MAX_SHARES     8
#define ENCRYPTED_FLAG 0x8000

#define MIGRATION_MARKER_MAGIC  0x4D494752
#define MIGRATION_MARKER_OFFSET (STORAGE_SECTOR_SIZE - sizeof(migration_marker_t))

typedef struct {
    uint32_t magic;
    uint8_t slot_idx;
    uint8_t reserved[3];
} __attribute__((packed)) migration_marker_t;

typedef struct {
    char group[STORAGE_GROUP_LEN + 1];
    uint16_t share_len;
    uint8_t format_version;
    uint8_t flags;
    uint8_t share_data[STORAGE_SHARE_LEN];
    uint8_t nonce[STORAGE_CRYPTO_NONCE_SIZE];
    uint8_t tag[STORAGE_CRYPTO_TAG_SIZE];
    uint8_t reserved[159];
} __attribute__((packed)) share_slot_t;

static const esp_partition_t *storage_partition = NULL;
static bool initialized = false;
static uint8_t sector_buf[STORAGE_SECTOR_SIZE];
static share_slot_t work_slot;

bool storage_is_initialized(void) {
    return initialized;
}

const esp_partition_t *storage_get_partition(void) {
    return storage_partition;
}

uint8_t *storage_get_sector_buf(void) {
    return sector_buf;
}

bool storage_validate_group_name(const char *group) {
    if (group == NULL) {
        return false;
    }
    size_t len = strnlen(group, STORAGE_GROUP_LEN + 1);
    if (len == 0 || len > STORAGE_GROUP_LEN) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)group[i];
        if (!isalnum(c) && c != '_' && c != '-') {
            return false;
        }
    }
    return true;
}

void storage_pad_group_name(char padded[STORAGE_GROUP_LEN + 1], const char *group) {
    memset(padded, 0, STORAGE_GROUP_LEN + 1);
    strncpy(padded, group, STORAGE_GROUP_LEN);
}

static uint16_t slot_data_len(const share_slot_t *slot) {
    return slot->share_len & ~ENCRYPTED_FLAG;
}

static bool slot_is_empty(const share_slot_t *slot) {
    return slot->share_len == 0xFFFF || (unsigned char)slot->group[0] == 0xFF ||
           slot_data_len(slot) == 0;
}

static bool slot_is_v1(const share_slot_t *slot) {
    return slot->format_version == 0xFF || slot->format_version == STORAGE_FORMAT_V1;
}

static bool slot_is_corrupt(const share_slot_t *slot) {
    uint8_t version = slot->format_version;
    return version != 0xFF && version != STORAGE_FORMAT_V1 && version != STORAGE_FORMAT_V2 &&
           version != STORAGE_FORMAT_V3;
}

static bool slot_is_valid(const share_slot_t *slot) {
    return !slot_is_empty(slot) && slot_data_len(slot) <= STORAGE_SHARE_LEN &&
           !slot_is_corrupt(slot);
}

static void null_terminate_group(share_slot_t *slot) {
    slot->group[STORAGE_GROUP_LEN] = '\0';
}

int storage_init(void) {
    if (initialized)
        return 0;

    storage_partition = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY,
                                                 PARTITION_NAME);
    if (!storage_partition) {
        ESP_LOGE(TAG, "Storage partition '%s' not found", PARTITION_NAME);
        return -1;
    }

    ESP_LOGI(TAG, "Storage initialized: %s at 0x%lx (%lu bytes)", storage_partition->label,
             storage_partition->address, storage_partition->size);
    initialized = true;
    return 0;
}

static int write_migration_marker(uint8_t slot_idx) {
    migration_marker_t marker;
    marker.magic = MIGRATION_MARKER_MAGIC;
    marker.slot_idx = slot_idx;
    memset(marker.reserved, 0, sizeof(marker.reserved));

    esp_err_t err = esp_partition_read(storage_partition, 0, sector_buf, STORAGE_SECTOR_SIZE);
    if (err != ESP_OK) {
        return STORAGE_ERR_IO;
    }

    memcpy(sector_buf + MIGRATION_MARKER_OFFSET, &marker, sizeof(marker));

    err = esp_partition_erase_range(storage_partition, 0, STORAGE_SECTOR_SIZE);
    if (err != ESP_OK) {
        secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
        return STORAGE_ERR_IO;
    }

    err = esp_partition_write(storage_partition, 0, sector_buf, STORAGE_SECTOR_SIZE);
    secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
    return (err == ESP_OK) ? STORAGE_OK : STORAGE_ERR_IO;
}

static int clear_migration_marker(void) {
    esp_err_t err = esp_partition_read(storage_partition, 0, sector_buf, STORAGE_SECTOR_SIZE);
    if (err != ESP_OK) {
        return STORAGE_ERR_IO;
    }

    memset(sector_buf + MIGRATION_MARKER_OFFSET, 0xFF, sizeof(migration_marker_t));

    err = esp_partition_erase_range(storage_partition, 0, STORAGE_SECTOR_SIZE);
    if (err != ESP_OK) {
        secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
        return STORAGE_ERR_IO;
    }

    err = esp_partition_write(storage_partition, 0, sector_buf, STORAGE_SECTOR_SIZE);
    secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
    return (err == ESP_OK) ? STORAGE_OK : STORAGE_ERR_IO;
}

static bool check_migration_marker(uint8_t *slot_idx_out) {
    migration_marker_t marker;
    if (esp_partition_read(storage_partition, MIGRATION_MARKER_OFFSET, &marker, sizeof(marker)) !=
        ESP_OK) {
        return false;
    }
    if (marker.magic != MIGRATION_MARKER_MAGIC) {
        return false;
    }
    if (slot_idx_out) {
        *slot_idx_out = marker.slot_idx;
    }
    return true;
}

static int migrate_slot_v1_to_v2(int slot_idx, share_slot_t *slot) {
    if (!storage_crypto_is_initialized()) {
        return STORAGE_ERR_CRYPTO_NOT_INIT;
    }

    uint16_t actual_len = slot_data_len(slot);
    uint8_t plaintext[STORAGE_SHARE_LEN];
    int ret;

    if (!(slot->share_len & ENCRYPTED_FLAG)) {
        return STORAGE_ERR_INVALID_DATA;
    }

    ret = storage_crypto_decrypt(slot->share_data, actual_len, NULL, 0, slot->nonce, slot->tag,
                                 plaintext);
    if (ret != 0) {
        secure_memzero(plaintext, sizeof(plaintext));
        /* Nothing has been written yet, so a decrypt that did not run to a verdict leaves the
         * slot as it was for the next unlock to retry. */
        return ret == STORAGE_CRYPTO_ERR_AUTH ? STORAGE_ERR_DECRYPT : STORAGE_ERR_MIGRATION;
    }

    null_terminate_group(slot);
    if (!storage_validate_group_name(slot->group)) {
        secure_memzero(plaintext, sizeof(plaintext));
        return STORAGE_ERR_INVALID_GROUP;
    }

    ret = write_migration_marker((uint8_t)slot_idx);
    if (ret != STORAGE_OK) {
        secure_memzero(plaintext, sizeof(plaintext));
        return ret;
    }

    size_t sector_offset =
        (slot_idx * STORAGE_SHARE_SLOT_SIZE / STORAGE_SECTOR_SIZE) * STORAGE_SECTOR_SIZE;
    esp_err_t err =
        esp_partition_read(storage_partition, sector_offset, sector_buf, STORAGE_SECTOR_SIZE);
    if (err != ESP_OK) {
        secure_memzero(plaintext, sizeof(plaintext));
        secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
        return STORAGE_ERR_IO;
    }

    memset(&work_slot, 0, sizeof(work_slot));
    memcpy(work_slot.group, slot->group, STORAGE_GROUP_LEN + 1);
    work_slot.format_version = STORAGE_FORMAT_CURRENT;
    work_slot.flags = 0;

    uint8_t encrypted[STORAGE_SHARE_LEN];
    ret = storage_crypto_encrypt(plaintext, actual_len, (const uint8_t *)work_slot.group,
                                 STORAGE_GROUP_LEN + 1, work_slot.nonce, encrypted, work_slot.tag);
    secure_memzero(plaintext, sizeof(plaintext));
    if (ret != 0) {
        secure_memzero(&work_slot, sizeof(work_slot));
        secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
        return STORAGE_ERR_ENCRYPT;
    }

    work_slot.share_len = actual_len | ENCRYPTED_FLAG;
    memcpy(work_slot.share_data, encrypted, actual_len);
    secure_memzero(encrypted, sizeof(encrypted));

    size_t slot_offset_in_sector = (slot_idx * STORAGE_SHARE_SLOT_SIZE) % STORAGE_SECTOR_SIZE;
    memcpy(sector_buf + slot_offset_in_sector, &work_slot, sizeof(work_slot));
    memset(sector_buf + MIGRATION_MARKER_OFFSET, 0xFF, sizeof(migration_marker_t));
    secure_memzero(&work_slot, sizeof(work_slot));

    err = esp_partition_erase_range(storage_partition, sector_offset, STORAGE_SECTOR_SIZE);
    if (err != ESP_OK) {
        secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
        return STORAGE_ERR_IO;
    }

    err = esp_partition_write(storage_partition, sector_offset, sector_buf, STORAGE_SECTOR_SIZE);
    if (err != ESP_OK) {
        secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
        return STORAGE_ERR_IO;
    }

    share_slot_t verify_slot;
    err = esp_partition_read(storage_partition, slot_idx * STORAGE_SHARE_SLOT_SIZE, &verify_slot,
                             sizeof(verify_slot));
    secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
    if (err != ESP_OK) {
        return STORAGE_ERR_IO;
    }

    if (verify_slot.format_version != STORAGE_FORMAT_CURRENT ||
        verify_slot.share_len != (actual_len | ENCRYPTED_FLAG) ||
        ct_compare(verify_slot.group, slot->group, STORAGE_GROUP_LEN) != 0) {
        secure_memzero(&verify_slot, sizeof(verify_slot));
        return STORAGE_ERR_IO;
    }
    secure_memzero(&verify_slot, sizeof(verify_slot));

    return STORAGE_OK;
}

static int recover_interrupted_slot(int slot_idx) {
    share_slot_t slot;
    esp_err_t err = esp_partition_read(storage_partition, slot_idx * STORAGE_SHARE_SLOT_SIZE, &slot,
                                       sizeof(slot));
    if (err != ESP_OK) {
        return STORAGE_ERR_IO;
    }

    if (slot_is_empty(&slot)) {
        ESP_LOGW(TAG, "Interrupted slot %d is empty, nothing to recover", slot_idx);
        return STORAGE_OK;
    }

    null_terminate_group(&slot);
    if (!storage_validate_group_name(slot.group)) {
        ESP_LOGW(TAG, "Interrupted slot %d has invalid group, clearing", slot_idx);
        goto clear_slot;
    }

    uint16_t actual_len = slot_data_len(&slot);
    if (actual_len == 0 || actual_len > STORAGE_SHARE_LEN || !(slot.share_len & ENCRYPTED_FLAG)) {
        ESP_LOGW(TAG, "Interrupted slot %d has invalid data, clearing", slot_idx);
        goto clear_slot;
    }

    uint8_t plaintext[STORAGE_SHARE_LEN];

    /* Any format but V1 is checked with its group as AAD first: a marker left for a retry
     * can point at a slot rewritten in the current format since. */
    if (!slot_is_v1(&slot)) {
        int ret = storage_crypto_decrypt(slot.share_data, actual_len, (const uint8_t *)slot.group,
                                         STORAGE_GROUP_LEN + 1, slot.nonce, slot.tag, plaintext);
        secure_memzero(plaintext, sizeof(plaintext));
        if (ret == 0) {
            ESP_LOGI(TAG, "Interrupted slot %d is valid V2, no recovery needed", slot_idx);
            return STORAGE_OK;
        }
        if (ret != STORAGE_CRYPTO_ERR_AUTH) {
            return STORAGE_ERR_IO;
        }
    }

    int ret = storage_crypto_decrypt(slot.share_data, actual_len, NULL, 0, slot.nonce, slot.tag,
                                     plaintext);
    secure_memzero(plaintext, sizeof(plaintext));
    if (ret == 0) {
        ESP_LOGI(TAG, "Interrupted slot %d recoverable as V1, will re-migrate", slot_idx);
        slot.format_version = STORAGE_FORMAT_V1;
        return STORAGE_OK;
    }
    /* Only a slot proven not to authenticate is cleared; an engine error, a decrypt that
     * never started, or any value no branch expects is not proof, and keeps it. */
    if (ret != STORAGE_CRYPTO_ERR_AUTH) {
        return STORAGE_ERR_IO;
    }

    ESP_LOGW(TAG, "Interrupted slot %d unrecoverable, clearing", slot_idx);

clear_slot:;
    size_t sector_offset =
        (slot_idx * STORAGE_SHARE_SLOT_SIZE / STORAGE_SECTOR_SIZE) * STORAGE_SECTOR_SIZE;
    err = esp_partition_read(storage_partition, sector_offset, sector_buf, STORAGE_SECTOR_SIZE);
    if (err != ESP_OK) {
        secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
        return STORAGE_ERR_IO;
    }

    size_t slot_offset_in_sector = (slot_idx * STORAGE_SHARE_SLOT_SIZE) % STORAGE_SECTOR_SIZE;
    memset(sector_buf + slot_offset_in_sector, 0xFF, sizeof(share_slot_t));

    err = esp_partition_erase_range(storage_partition, sector_offset, STORAGE_SECTOR_SIZE);
    if (err != ESP_OK) {
        secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
        return STORAGE_ERR_IO;
    }

    err = esp_partition_write(storage_partition, sector_offset, sector_buf, STORAGE_SECTOR_SIZE);
    secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
    return (err == ESP_OK) ? STORAGE_OK : STORAGE_ERR_IO;
}

/* Written by firmware before protocol 2 and never read now: session checkpoints holding
 * encrypted signing nonces after the metadata slots, and DKG round state in the
 * "checkpoint" partition. */
#define RETIRED_SESSION_CHECKPOINT_OFFSET \
    (STORAGE_METADATA_SECTOR_OFFSET + STORAGE_METADATA_SLOT_SIZE * STORAGE_MAX_SHARES)
#define RETIRED_SESSION_CHECKPOINT_SIZE (4 * STORAGE_SECTOR_SIZE)
#define RETIRED_CHECKPOINT_PARTITION    "checkpoint"

/* Erases [offset, offset + size) only if any byte is still written, so an unlock does not
 * wear the flash once the region is clean. Erased reads as 0xFF only while these data
 * partitions are not flash-encrypted; with encrypted data partitions this would erase on
 * every unlock. */
static int erase_if_written(const esp_partition_t *partition, size_t offset, size_t size) {
    for (size_t at = offset; at < offset + size; at += STORAGE_SECTOR_SIZE) {
        if (esp_partition_read(partition, at, sector_buf, STORAGE_SECTOR_SIZE) != ESP_OK) {
            secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
            return STORAGE_ERR_IO;
        }
        bool written = false;
        for (size_t i = 0; i < STORAGE_SECTOR_SIZE && !written; i++) {
            written = sector_buf[i] != 0xFF;
        }
        secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
        if (written) {
            return esp_partition_erase_range(partition, offset, size) == ESP_OK ? STORAGE_OK
                                                                                : STORAGE_ERR_IO;
        }
    }
    return STORAGE_OK;
}

static int erase_retired_checkpoints(void) {
    int ret = erase_if_written(storage_partition, RETIRED_SESSION_CHECKPOINT_OFFSET,
                               RETIRED_SESSION_CHECKPOINT_SIZE);
    const esp_partition_t *checkpoints = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, RETIRED_CHECKPOINT_PARTITION);
    if (checkpoints != NULL && checkpoints->size % STORAGE_SECTOR_SIZE == 0) {
        int part_ret = erase_if_written(checkpoints, 0, checkpoints->size);
        if (ret == STORAGE_OK) {
            ret = part_ret;
        }
    }
    return ret;
}

int storage_migrate_if_needed(void) {
    if (!initialized) {
        return STORAGE_ERR_NOT_INIT;
    }
    if (!storage_crypto_is_initialized()) {
        return STORAGE_ERR_CRYPTO_NOT_INIT;
    }

    uint8_t interrupted_slot;
    bool marker_held = false;
    if (check_migration_marker(&interrupted_slot)) {
        ESP_LOGW(TAG, "Detected interrupted migration for slot %d, attempting recovery",
                 interrupted_slot);
        int recover_ret =
            interrupted_slot < MAX_SHARES ? recover_interrupted_slot(interrupted_slot) : STORAGE_OK;
        /* The marker stays for the next unlock to retry, and no other slot is migrated
         * meanwhile: a migration writes its own marker and would replace this one. */
        if (recover_ret == STORAGE_ERR_IO) {
            ESP_LOGE(TAG, "Could not recover interrupted slot %d; retrying at next unlock",
                     interrupted_slot);
            marker_held = true;
        } else {
            int clear_ret = clear_migration_marker();
            if (clear_ret != STORAGE_OK) {
                ESP_LOGE(TAG, "Failed to clear migration marker");
                return clear_ret;
            }
        }
    }

    int migrated = 0;
    bool deferred = false;
    for (int i = 0; i < MAX_SHARES; i++) {
        share_slot_t slot;
        esp_err_t err =
            esp_partition_read(storage_partition, i * STORAGE_SHARE_SLOT_SIZE, &slot, sizeof(slot));
        if (err != ESP_OK || !slot_is_valid(&slot)) {
            continue;
        }
        null_terminate_group(&slot);

        if (slot_is_v1(&slot) && marker_held) {
            secure_memzero(&slot, sizeof(slot));
            deferred = true;
            continue;
        }
        if (slot_is_v1(&slot)) {
            ESP_LOGD(TAG, "Migrating slot %d from V1 to V2", i);
            int ret = migrate_slot_v1_to_v2(i, &slot);
            secure_memzero(&slot, sizeof(slot));
            if (ret == STORAGE_ERR_MIGRATION) {
                ESP_LOGW(TAG, "Slot %d could not be decrypted to migrate; retrying at next unlock",
                         i);
                deferred = true;
                continue;
            }
            if (ret != STORAGE_OK) {
                ESP_LOGE(TAG, "Migration failed for slot %d: %d", i, ret);
                return ret;
            }
            migrated++;
        } else {
            secure_memzero(&slot, sizeof(slot));
        }
    }

    if (migrated > 0) {
        ESP_LOGI(TAG, "Migrated %d slot(s) to V2 format", migrated);
    }
    /* A failed erase must not cost the user the unlock; the next unlock tries again. */
    int erase_ret = erase_retired_checkpoints();
    if (erase_ret != STORAGE_OK) {
        ESP_LOGW(TAG, "Could not erase retired checkpoints: %d", erase_ret);
    }
    return deferred ? STORAGE_ERR_MIGRATION : STORAGE_OK;
}

int storage_save_share(const char *group, const char *share_hex) {
    KEEP_ASSERT(group != NULL);
    KEEP_ASSERT(share_hex != NULL);

    if (!initialized) {
        return STORAGE_ERR_NOT_INIT;
    }
    if (!storage_validate_group_name(group)) {
        return STORAGE_ERR_INVALID_GROUP;
    }
    if (!share_hex) {
        return STORAGE_ERR_INVALID_DATA;
    }
    if (!storage_crypto_is_initialized()) {
        return STORAGE_ERR_CRYPTO_NOT_INIT;
    }

    unsigned char share_bytes[STORAGE_SHARE_LEN];
    int share_len = hex_to_bytes(share_hex, share_bytes, sizeof(share_bytes));
    if (share_len < 0) {
        secure_memzero(share_bytes, sizeof(share_bytes));
        return STORAGE_ERR_INVALID_DATA;
    }

    char padded_group[STORAGE_GROUP_LEN + 1];
    storage_pad_group_name(padded_group, group);

    int target_slot = -1;
    for (int i = 0; i < MAX_SHARES; i++) {
        share_slot_t slot;
        esp_err_t err = esp_partition_read(storage_partition, (size_t)i * STORAGE_SHARE_SLOT_SIZE,
                                           &slot, sizeof(slot));
        if (err != ESP_OK) {
            continue;
        }
        null_terminate_group(&slot);
        if (slot_is_valid(&slot) &&
            ct_compare(slot.group, padded_group, STORAGE_GROUP_LEN + 1) == 0) {
            target_slot = i;
            break;
        }
        if (target_slot < 0 && slot_is_empty(&slot)) {
            target_slot = i;
        }
    }

    if (target_slot < 0) {
        secure_memzero(share_bytes, sizeof(share_bytes));
        return STORAGE_ERR_NO_SLOT;
    }

    size_t sector_offset =
        ((size_t)target_slot * STORAGE_SHARE_SLOT_SIZE / STORAGE_SECTOR_SIZE) * STORAGE_SECTOR_SIZE;
    esp_err_t err =
        esp_partition_read(storage_partition, sector_offset, sector_buf, STORAGE_SECTOR_SIZE);
    if (err != ESP_OK) {
        secure_memzero(share_bytes, sizeof(share_bytes));
        return STORAGE_ERR_IO;
    }

    memset(&work_slot, 0, sizeof(work_slot));
    strncpy(work_slot.group, group, STORAGE_GROUP_LEN);
    work_slot.group[STORAGE_GROUP_LEN] = '\0';
    work_slot.format_version = STORAGE_FORMAT_CURRENT;
    work_slot.flags = 0;

    uint8_t encrypted[STORAGE_SHARE_LEN];
    if (storage_crypto_encrypt(share_bytes, share_len, (const uint8_t *)work_slot.group,
                               STORAGE_GROUP_LEN + 1, work_slot.nonce, encrypted,
                               work_slot.tag) != 0) {
        secure_memzero(share_bytes, sizeof(share_bytes));
        secure_memzero(&work_slot, sizeof(work_slot));
        return STORAGE_ERR_ENCRYPT;
    }
    secure_memzero(share_bytes, sizeof(share_bytes));

    work_slot.share_len = (uint16_t)share_len | ENCRYPTED_FLAG;
    memcpy(work_slot.share_data, encrypted, share_len);
    secure_memzero(encrypted, sizeof(encrypted));

    size_t slot_offset_in_sector =
        ((size_t)target_slot * STORAGE_SHARE_SLOT_SIZE) % STORAGE_SECTOR_SIZE;
    memcpy(sector_buf + slot_offset_in_sector, &work_slot, sizeof(work_slot));
    secure_memzero(&work_slot, sizeof(work_slot));

    err = esp_partition_erase_range(storage_partition, sector_offset, STORAGE_SECTOR_SIZE);
    if (err != ESP_OK) {
        secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
        return STORAGE_ERR_IO;
    }

    err = esp_partition_write(storage_partition, sector_offset, sector_buf, STORAGE_SECTOR_SIZE);
    secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
    return (err == ESP_OK) ? STORAGE_OK : STORAGE_ERR_IO;
}

/* The storage_crypto_decrypt result for `slot`, with the AAD its format uses. */
static int decrypt_slot(share_slot_t *slot, uint16_t data_len, uint8_t *out) {
    bool is_v1 = slot_is_v1(slot);
    return storage_crypto_decrypt(slot->share_data, data_len,
                                  is_v1 ? NULL : (const uint8_t *)slot->group,
                                  is_v1 ? 0 : STORAGE_GROUP_LEN + 1, slot->nonce, slot->tag, out);
}

/* Decrypts slot `i` under the PIN being checked and discards the result: STORAGE_OK,
 * STORAGE_ERR_IO when the slot could not be read or the decrypt never started, otherwise
 * STORAGE_ERR_DECRYPT. An engine error or a value no branch expects refuses the PIN, so
 * the check fails closed. */
static int try_slot(int i) {
    share_slot_t slot;
    int ret = STORAGE_ERR_IO;
    if (esp_partition_read(storage_partition, (size_t)i * STORAGE_SHARE_SLOT_SIZE, &slot,
                           sizeof(slot)) == ESP_OK) {
        null_terminate_group(&slot);
        uint8_t decrypted[STORAGE_SHARE_LEN];
        int dec = decrypt_slot(&slot, slot_data_len(&slot), decrypted);
        secure_memzero(decrypted, sizeof(decrypted));
        ret = STORAGE_ERR_DECRYPT;
        if (dec == 0) {
            ret = STORAGE_OK;
        } else if (dec == -1 || dec > 0) {
            ESP_LOGE(TAG, "Share decryption could not be run: %d", dec);
            ret = STORAGE_ERR_IO;
        }
    }
    secure_memzero(&slot, sizeof(slot));
    return ret;
}

/* Proves the PIN against the stored shares as one counted attempt, accepted if any share
 * decrypts, so one damaged slot cannot make the right PIN count as a failure.
 * STORAGE_ERR_NOT_FOUND only when the partition was read and holds no shares; storage that
 * cannot be read refuses instead of taking the PIN on trust. */
static int verify_pin_with_shares(void) {
    if (!initialized) {
        return STORAGE_ERR_NOT_INIT;
    }
    bool valid[MAX_SHARES] = {false};
    bool any = false;
    for (int i = 0; i < MAX_SHARES; i++) {
        share_slot_t slot;
        if (esp_partition_read(storage_partition, (size_t)i * STORAGE_SHARE_SLOT_SIZE, &slot,
                               sizeof(slot)) != ESP_OK) {
            secure_memzero(&slot, sizeof(slot));
            return STORAGE_ERR_IO;
        }
        valid[i] = slot_is_valid(&slot) && (slot.share_len & ENCRYPTED_FLAG);
        any = any || valid[i];
        secure_memzero(&slot, sizeof(slot));
    }
    if (!any) {
        return STORAGE_ERR_NOT_FOUND;
    }

    if (storage_crypto_begin_attempt() != 0) {
        return STORAGE_ERR_IO;
    }
    bool proven = false;
    bool refused = false;
    bool saw_io = false;
    for (int i = 0; i < MAX_SHARES && !proven; i++) {
        if (!valid[i]) {
            continue;
        }
        int ret = try_slot(i);
        if (ret == STORAGE_OK) {
            proven = true;
        } else if (ret == STORAGE_ERR_IO) {
            saw_io = true;
        } else {
            refused = true;
        }
    }
    /* A slot that could not be read, or a decrypt that never started, says nothing about
     * the PIN, so the attempt is abandoned: but only when no slot proved or refused it, on a
     * second look too. Any other outcome counts, so a skipped branch fails closed. */
    if (!proven && !refused && saw_io) {
        if (!refused && saw_io) {
            storage_crypto_abandon_attempt();
        } else {
            storage_crypto_record_attempt(false);
        }
        return STORAGE_ERR_IO;
    }
    int saved = storage_crypto_record_attempt(proven);
    if (!proven) {
        return STORAGE_ERR_DECRYPT;
    }
    /* Unsaved, the attempt still reads as pending and counts as a failure at boot. */
    return saved == 0 ? STORAGE_OK : STORAGE_ERR_IO;
}

int storage_unlock(const char *pin) {
    int ret = storage_crypto_init(pin);
    if (ret != 0) {
        return ret;
    }
    ret = storage_crypto_check_verifier();
    if (ret == -1) {
        ret = STORAGE_ERR_IO;
    } else if (ret == STORAGE_CRYPTO_NO_VERIFIER) {
        ret = verify_pin_with_shares();
        if (ret == STORAGE_ERR_DECRYPT) {
            ret = ERR_PIN_INVALID;
        } else if (ret == STORAGE_ERR_NOT_FOUND && !storage_crypto_can_keep_verifier()) {
            /* No share to check against and nowhere to keep the PIN: taking it on trust
             * would let anyone set it. */
            ret = ERR_PIN_NO_STATE;
        } else if (ret == STORAGE_OK || ret == STORAGE_ERR_NOT_FOUND) {
            ret = storage_crypto_store_verifier() == 0 ? 0 : STORAGE_ERR_IO;
        }
    }
    if (ret != 0) {
        storage_crypto_clear();
    }
    return ret;
}

/* STORAGE_ERR_NOT_FOUND when `slot` does not hold `padded_group`'s share, so the caller
 * keeps looking; otherwise the result of loading it. */
static int load_matching_slot(share_slot_t *slot, const char *padded_group, char *share_hex,
                              size_t len) {
    if (!slot_is_valid(slot)) {
        return STORAGE_ERR_NOT_FOUND;
    }
    null_terminate_group(slot);
    if (ct_compare(slot->group, padded_group, STORAGE_GROUP_LEN + 1) != 0) {
        return STORAGE_ERR_NOT_FOUND;
    }

    uint16_t actual_len = slot_data_len(slot);
    if (actual_len * 2 + 1 > len) {
        ESP_LOGE(TAG, "Output buffer too small");
        secure_memzero(slot, sizeof(*slot));
        return STORAGE_ERR_INVALID_DATA;
    }
    if (!(slot->share_len & ENCRYPTED_FLAG)) {
        secure_memzero(slot, sizeof(*slot));
        return STORAGE_ERR_INVALID_DATA;
    }

    /* The PIN was proven at unlock, so a tag mismatch here is a damaged or tampered slot,
     * not a guess, and is not counted. Anything else may read next time and is
     * STORAGE_ERR_IO, so a share is never reported damaged on an engine error. */
    uint8_t decrypted[STORAGE_SHARE_LEN];
    int ret = decrypt_slot(slot, actual_len, decrypted);
    if (ret == 0) {
        bytes_to_hex(decrypted, actual_len, share_hex, len);
        ret = STORAGE_OK;
    } else if (ret == STORAGE_CRYPTO_ERR_AUTH) {
        ESP_LOGE(TAG, "Share decryption failed - slot damaged or tampered");
        ret = STORAGE_ERR_DECRYPT;
    } else {
        ESP_LOGE(TAG, "Share decryption could not be run: %d", ret);
        ret = STORAGE_ERR_IO;
    }
    secure_memzero(decrypted, sizeof(decrypted));
    secure_memzero(slot, sizeof(*slot));
    return ret;
}

int storage_load_share(const char *group, char *share_hex, size_t len) {
    KEEP_ASSERT(group != NULL);
    KEEP_ASSERT(share_hex != NULL);
    KEEP_ASSERT(len > 0);

    if (!initialized) {
        return STORAGE_ERR_NOT_INIT;
    }
    if (!storage_crypto_is_initialized()) {
        return STORAGE_ERR_CRYPTO_NOT_INIT;
    }
    int rate_check = storage_crypto_check_rate_limit();
    if (rate_check != 0) {
        return rate_check;
    }

    char padded_group[STORAGE_GROUP_LEN + 1];
    storage_pad_group_name(padded_group, group);

    bool read_failed = false;
    for (int i = 0; i < MAX_SHARES; i++) {
        share_slot_t slot;
        esp_err_t err = esp_partition_read(storage_partition, (size_t)i * STORAGE_SHARE_SLOT_SIZE,
                                           &slot, sizeof(slot));
        if (err != ESP_OK) {
            read_failed = true;
            continue;
        }
        int ret = load_matching_slot(&slot, padded_group, share_hex, len);
        if (ret != STORAGE_ERR_NOT_FOUND) {
            return ret;
        }
    }

    return read_failed ? STORAGE_ERR_IO : STORAGE_ERR_NOT_FOUND;
}

int storage_delete_share(const char *group) {
    KEEP_ASSERT(group != NULL);

    if (!initialized) {
        return STORAGE_ERR_NOT_INIT;
    }
    /* Deleting needs the PIN too; otherwise a host could empty the device and then set a
     * PIN of its own at the next unlock. */
    if (!storage_crypto_is_initialized()) {
        return STORAGE_ERR_CRYPTO_NOT_INIT;
    }

    char padded_group[STORAGE_GROUP_LEN + 1];
    storage_pad_group_name(padded_group, group);

    for (int i = 0; i < MAX_SHARES; i++) {
        share_slot_t slot;
        esp_err_t err = esp_partition_read(storage_partition, (size_t)i * STORAGE_SHARE_SLOT_SIZE,
                                           &slot, sizeof(slot));
        if (err != ESP_OK || !slot_is_valid(&slot)) {
            continue;
        }

        null_terminate_group(&slot);
        if (ct_compare(slot.group, padded_group, STORAGE_GROUP_LEN + 1) != 0) {
            continue;
        }

        size_t sector_offset =
            ((size_t)i * STORAGE_SHARE_SLOT_SIZE / STORAGE_SECTOR_SIZE) * STORAGE_SECTOR_SIZE;
        err = esp_partition_read(storage_partition, sector_offset, sector_buf, STORAGE_SECTOR_SIZE);
        if (err != ESP_OK) {
            secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
            return STORAGE_ERR_IO;
        }

        size_t slot_offset_in_sector = ((size_t)i * STORAGE_SHARE_SLOT_SIZE) % STORAGE_SECTOR_SIZE;
        memset(sector_buf + slot_offset_in_sector, 0xFF, sizeof(share_slot_t));

        err = esp_partition_erase_range(storage_partition, sector_offset, STORAGE_SECTOR_SIZE);
        if (err != ESP_OK) {
            secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
            return STORAGE_ERR_IO;
        }

        err =
            esp_partition_write(storage_partition, sector_offset, sector_buf, STORAGE_SECTOR_SIZE);
        secure_memzero(sector_buf, STORAGE_SECTOR_SIZE);
        if (err == ESP_OK) {
            ESP_LOGD(TAG, "Deleted share");
        }
        return err == ESP_OK ? STORAGE_OK : STORAGE_ERR_IO;
    }

    return STORAGE_ERR_NOT_FOUND;
}

_Static_assert(sizeof(share_slot_t) == STORAGE_SHARE_SLOT_SIZE,
               "share_slot_t must equal STORAGE_SHARE_SLOT_SIZE");

int storage_list_shares(char groups[][STORAGE_GROUP_LEN + 1], int max_groups) {
    return storage_list_shares_ex(groups, max_groups, NULL);
}

int storage_list_shares_ex(char groups[][STORAGE_GROUP_LEN + 1], int max_groups,
                           bool *read_failed) {
    if (read_failed) {
        *read_failed = false;
    }
    /* Not KEEP_ASSERT: its ERR_ASSERT is positive and would read as a count. */
    if (!initialized || !groups || max_groups < 0) {
        return -1;
    }

    int count = 0;
    for (int i = 0; i < MAX_SHARES && count < max_groups; i++) {
        share_slot_t slot;
        esp_err_t err = esp_partition_read(storage_partition, (size_t)i * STORAGE_SHARE_SLOT_SIZE,
                                           &slot, sizeof(slot));
        if (err != ESP_OK) {
            if (read_failed) {
                *read_failed = true;
            }
            continue;
        }
        if (!slot_is_valid(&slot)) {
            continue;
        }
        null_terminate_group(&slot);
        strncpy(groups[count], slot.group, STORAGE_GROUP_LEN);
        groups[count][STORAGE_GROUP_LEN] = '\0';
        count++;
    }

    return count;
}

bool storage_has_share(const char *group) {
    if (!initialized) {
        return false;
    }

    char padded_group[STORAGE_GROUP_LEN + 1];
    storage_pad_group_name(padded_group, group);

    for (int i = 0; i < MAX_SHARES; i++) {
        share_slot_t slot;
        esp_err_t err = esp_partition_read(storage_partition, (size_t)i * STORAGE_SHARE_SLOT_SIZE,
                                           &slot, sizeof(slot));
        if (err != ESP_OK || !slot_is_valid(&slot)) {
            continue;
        }
        null_terminate_group(&slot);
        if (ct_compare(slot.group, padded_group, STORAGE_GROUP_LEN + 1) == 0) {
            return true;
        }
    }

    return false;
}

void storage_cleanup(void) {
    secure_memzero(sector_buf, sizeof(sector_buf));
    secure_memzero(&work_slot, sizeof(work_slot));
    storage_export_cleanup();
    initialized = false;
    storage_partition = NULL;
}
