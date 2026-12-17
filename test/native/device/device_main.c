// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

/* A host build of the device's request handlers for end-to-end tests. Only flash,
 * share storage and the secure element are replaced; signing, PSBT and policy code
 * is the firmware's own. Reads one JSON-RPC request per line on stdin and writes
 * one response per line on stdout. Not a test_* binary: it blocks on stdin. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cJSON.h>
#include <wally_core.h>
#include <wally_psbt.h>
#include <wally_psbt_members.h>
#include <wally_transaction.h>

#include "bitcoin_rpc.h"
#include "esp_partition.h"
#include "frost_signer.h"
#include "frost_tr.h"
#include "frost_tr_task.h"
#include "policy.h"
#include "protocol.h"
#include "random_utils.h"
#include "sign_approval.h"
#include "storage.h"
#include "ux_interface.h"

static struct {
    char group[STORAGE_GROUP_LEN + 1];
    char share_hex[STORAGE_SHARE_LEN * 2 + 1];
    bool used;
    int load_error;
    bool unlisted; /* its slot read fails while listing, as storage.c reports it */
} shares[STORAGE_MAX_SHARES];

int storage_save_share(const char *group, const char *share_hex) {
    if (!group || !share_hex || strlen(group) > STORAGE_GROUP_LEN ||
        strlen(share_hex) > STORAGE_SHARE_LEN * 2) {
        return STORAGE_ERR_INVALID_DATA;
    }
    for (int i = 0; i < STORAGE_MAX_SHARES; i++) {
        if (!shares[i].used || strcmp(shares[i].group, group) == 0) {
            shares[i].used = true;
            strcpy(shares[i].group, group);
            strcpy(shares[i].share_hex, share_hex);
            shares[i].load_error = STORAGE_OK;
            return STORAGE_OK;
        }
    }
    return STORAGE_ERR_NO_SLOT;
}

int storage_load_share(const char *group, char *share_hex, size_t len) {
    for (int i = 0; i < STORAGE_MAX_SHARES; i++) {
        if (shares[i].used && strcmp(shares[i].group, group) == 0) {
            if (shares[i].load_error != STORAGE_OK) {
                return shares[i].load_error;
            }
            if (strlen(shares[i].share_hex) >= len) {
                return STORAGE_ERR_INVALID_DATA;
            }
            strcpy(share_hex, shares[i].share_hex);
            return STORAGE_OK;
        }
    }
    return STORAGE_ERR_NOT_FOUND;
}

int storage_delete_share(const char *group) {
    for (int i = 0; i < STORAGE_MAX_SHARES; i++) {
        if (shares[i].used && strcmp(shares[i].group, group) == 0) {
            memset(&shares[i], 0, sizeof(shares[i]));
            return 0;
        }
    }
    return -1;
}

int storage_list_shares(char groups[][STORAGE_GROUP_LEN + 1], int max_groups) {
    int n = 0;
    for (int i = 0; i < STORAGE_MAX_SHARES && n < max_groups; i++) {
        if (shares[i].used && !shares[i].unlisted) {
            strcpy(groups[n++], shares[i].group);
        }
    }
    return n;
}

int storage_list_shares_ex(char groups[][STORAGE_GROUP_LEN + 1], int max_groups,
                           bool *read_failed) {
    if (read_failed) {
        *read_failed = false;
        for (int i = 0; i < STORAGE_MAX_SHARES; i++) {
            *read_failed = *read_failed || (shares[i].used && shares[i].unlisted);
        }
    }
    return storage_list_shares(groups, max_groups);
}

bool storage_has_share(const char *group) {
    char buf[STORAGE_SHARE_LEN * 2 + 1];
    return storage_load_share(group, buf, sizeof(buf)) == 0;
}

int storage_load_metadata(const char *group, group_metadata_t *metadata) {
    (void)group;
    (void)metadata;
    return -1;
}

#define PARTITION_SIZE 65536
static uint8_t policy_flash[PARTITION_SIZE];
static const esp_partition_t policy_part = {.label = "policy", .size = PARTITION_SIZE};

const esp_partition_t *esp_partition_find_first(esp_partition_type_t type,
                                                esp_partition_subtype_t subtype,
                                                const char *label) {
    (void)type;
    (void)subtype;
    return strcmp(label, "policy") == 0 ? &policy_part : NULL;
}

esp_err_t esp_partition_read(const esp_partition_t *p, size_t off, void *dst, size_t size) {
    if (p != &policy_part || off + size > PARTITION_SIZE) {
        return ESP_FAIL;
    }
    memcpy(dst, policy_flash + off, size);
    return ESP_OK;
}

static bool fail_next_flash_write = false;

esp_err_t esp_partition_write(const esp_partition_t *p, size_t off, const void *src, size_t size) {
    if (p != &policy_part || off + size > PARTITION_SIZE) {
        return ESP_FAIL;
    }
    if (fail_next_flash_write) {
        fail_next_flash_write = false;
        return ESP_FAIL;
    }
    const uint8_t *s = src;
    for (size_t i = 0; i < size; i++) {
        policy_flash[off + i] &= s[i];
    }
    return ESP_OK;
}

esp_err_t esp_partition_erase_range(const esp_partition_t *p, size_t off, size_t size) {
    if (p != &policy_part || off + size > PARTITION_SIZE || off % 4096 || size % 4096) {
        return ESP_FAIL;
    }
    memset(policy_flash + off, 0xFF, size);
    return ESP_OK;
}

static void make_psbt(cJSON *params, int id, rpc_response_t *resp) {
    cJSON *key = cJSON_GetObjectItem(params, "xonly");
    cJSON *amount = cJSON_GetObjectItem(params, "amount");
    cJSON *sighash = cJSON_GetObjectItem(params, "sighash");
    uint8_t script[34] = {0x51, 0x20};
    size_t written = 0;
    if (!cJSON_IsString(key) || !cJSON_IsNumber(amount) || amount->valuedouble < 1000.0 ||
        wally_hex_to_bytes(key->valuestring, script + 2, 32, &written) != WALLY_OK ||
        written != 32) {
        protocol_error(resp, id, PROTOCOL_ERR_PARAMS, "bad params");
        return;
    }
    static const uint8_t prev_txid[32] = {0xab};
    uint64_t sats = (uint64_t)amount->valuedouble;
    struct wally_tx *tx = NULL;
    struct wally_psbt *psbt = NULL;
    struct wally_tx_output *utxo = NULL;
    char *b64 = NULL;
    int ok =
        wally_tx_init_alloc(2, 0, 1, 1, &tx) == WALLY_OK &&
        wally_tx_add_raw_input(tx, prev_txid, 32, 0, 0xfffffffd, NULL, 0, NULL, 0) == WALLY_OK &&
        wally_tx_add_raw_output(tx, sats - 1000, script, sizeof(script), 0) == WALLY_OK &&
        wally_psbt_from_tx(tx, 0, 0, &psbt) == WALLY_OK &&
        wally_tx_output_init_alloc(sats, script, sizeof(script), &utxo) == WALLY_OK &&
        wally_psbt_input_set_witness_utxo(&psbt->inputs[0], utxo) == WALLY_OK &&
        (!cJSON_IsNumber(sighash) ||
         wally_psbt_input_set_sighash(&psbt->inputs[0], (uint32_t)sighash->valueint) == WALLY_OK) &&
        wally_psbt_to_base64(psbt, 0, &b64) == WALLY_OK;
    if (ok) {
        static char result[PROTOCOL_MAX_PSBT_LEN + 32];
        snprintf(result, sizeof(result), "{\"psbt\":\"%s\"}", b64);
        protocol_success(resp, id, result);
    } else {
        protocol_error(resp, id, PROTOCOL_ERR_INTERNAL, "could not build PSBT");
    }
    wally_free_string(b64);
    wally_tx_output_free(utxo);
    wally_psbt_free(psbt);
    wally_tx_free(tx);
}

static void psbt_reply(struct wally_psbt *psbt, int id, rpc_response_t *resp) {
    char *b64 = NULL;
    if (wally_psbt_to_base64(psbt, 0, &b64) != WALLY_OK) {
        protocol_error(resp, id, PROTOCOL_ERR_INTERNAL, "could not encode PSBT");
        return;
    }
    static char result[PROTOCOL_MAX_PSBT_LEN + 32];
    snprintf(result, sizeof(result), "{\"psbt\":\"%s\"}", b64);
    protocol_success(resp, id, result);
    wally_free_string(b64);
}

static void set_sighash(cJSON *params, int id, rpc_response_t *resp) {
    cJSON *b64 = cJSON_GetObjectItem(params, "psbt");
    cJSON *sighash = cJSON_GetObjectItem(params, "sighash");
    struct wally_psbt *psbt = NULL;
    if (!cJSON_IsString(b64) || !cJSON_IsNumber(sighash) ||
        wally_psbt_from_base64(b64->valuestring, 0, &psbt) != WALLY_OK || psbt->num_inputs == 0 ||
        wally_psbt_input_set_sighash(&psbt->inputs[0], (uint32_t)sighash->valueint) != WALLY_OK) {
        protocol_error(resp, id, PROTOCOL_ERR_PARAMS, "bad params");
    } else {
        psbt_reply(psbt, id, resp);
    }
    wally_psbt_free(psbt);
}

static void finalize(cJSON *params, int id, rpc_response_t *resp) {
    cJSON *b64 = cJSON_GetObjectItem(params, "psbt");
    cJSON *sig_hex = cJSON_GetObjectItem(params, "witness_sig");
    struct wally_psbt *psbt = NULL;
    struct wally_tx_witness_stack *wit = NULL;
    struct wally_tx *tx = NULL;
    char *hex = NULL;
    uint8_t sig[65];
    size_t sig_len = 0;
    int ok = cJSON_IsString(b64) && cJSON_IsString(sig_hex) &&
             wally_hex_to_bytes(sig_hex->valuestring, sig, sizeof(sig), &sig_len) == WALLY_OK &&
             wally_psbt_from_base64(b64->valuestring, 0, &psbt) == WALLY_OK &&
             psbt->num_inputs > 0 && wally_tx_witness_stack_init_alloc(1, &wit) == WALLY_OK &&
             wally_tx_witness_stack_add(wit, sig, sig_len) == WALLY_OK &&
             wally_psbt_input_set_final_witness(&psbt->inputs[0], wit) == WALLY_OK &&
             wally_psbt_extract(psbt, 0, &tx) == WALLY_OK &&
             wally_tx_to_hex(tx, WALLY_TX_FLAG_USE_WITNESS, &hex) == WALLY_OK;
    if (ok) {
        static char result[PROTOCOL_MAX_PSBT_LEN + 32];
        snprintf(result, sizeof(result), "{\"hex\":\"%s\"}", hex);
        protocol_success(resp, id, result);
    } else {
        protocol_error(resp, id, PROTOCOL_ERR_PARAMS, "could not finalize");
    }
    wally_free_string(hex);
    wally_tx_free(tx);
    wally_tx_witness_stack_free(wit);
    wally_psbt_free(psbt);
}

/* The pin record lives in NVS on the device; here it is in memory. */
static bool pin_present = false;
static policy_pin_t pin_record;
static bool fail_pin_read = false;

int policy_pin_read(policy_pin_t *pin) {
    if (fail_pin_read) {
        return POLICY_ERR_STORAGE;
    }
    if (!pin_present) {
        return POLICY_ERR_NOT_FOUND;
    }
    memcpy(pin, &pin_record, sizeof(*pin));
    return 0;
}

static bool fail_next_pin_write = false;

int policy_pin_write(const policy_pin_t *pin) {
    if (fail_next_pin_write) {
        fail_next_pin_write = false;
        return POLICY_ERR_STORAGE;
    }
    memcpy(&pin_record, pin, sizeof(*pin));
    pin_present = true;
    return 0;
}

/* The display asks the user to trust a Warden key before the first policy is
 * pinned. Here the test sets the answer; unset, it refuses like a headless device. */
static bool confirm_answer = false;
static int confirm_prompts = 0;
static uint8_t confirm_last_key[32];

bool ux_confirm_warden_pin(const uint8_t pubkey[32], uint32_t timeout_ms) {
    (void)timeout_ms;
    confirm_prompts++;
    memcpy(confirm_last_key, pubkey, 32);
    return confirm_answer;
}

static int pin_reports_ok = 0;
static int pin_reports_failed = 0;

void ux_report_warden_pin(bool saved) {
    if (saved) {
        pin_reports_ok++;
    } else {
        pin_reports_failed++;
    }
}

static void test_fail_share_load(cJSON *params, int id, rpc_response_t *resp) {
    /* "damaged": the slot fails authentication as storage.c reports it; "missing": listed
     * but no load matches its name; "unreadable": a read that may succeed next time;
     * "unlisted": its slot cannot be read while listing; "none" clears any of them. */
    cJSON *group = cJSON_GetObjectItem(params, "group");
    cJSON *kind = cJSON_GetObjectItem(params, "kind");
    int code = -1;
    if (cJSON_IsString(kind)) {
        code = strcmp(kind->valuestring, "damaged") == 0      ? STORAGE_ERR_DECRYPT
               : strcmp(kind->valuestring, "missing") == 0    ? STORAGE_ERR_NOT_FOUND
               : strcmp(kind->valuestring, "unreadable") == 0 ? STORAGE_ERR_IO
               : strcmp(kind->valuestring, "unlisted") == 0   ? STORAGE_ERR_IO
               : strcmp(kind->valuestring, "none") == 0       ? STORAGE_OK
                                                              : -1;
    }
    bool unlisted = cJSON_IsString(kind) && strcmp(kind->valuestring, "unlisted") == 0;
    int slot = -1;
    for (int i = 0; cJSON_IsString(group) && i < STORAGE_MAX_SHARES; i++) {
        if (shares[i].used && strcmp(shares[i].group, group->valuestring) == 0) {
            slot = i;
        }
    }
    if (slot >= 0 && code != -1) {
        shares[slot].load_error = code;
        shares[slot].unlisted = unlisted;
        protocol_success(resp, id, "{\"ok\":true}");
    } else {
        protocol_error(resp, id, PROTOCOL_ERR_PARAMS, "bad group or kind");
    }
}

static void handle_test_method(const char *line, int id, rpc_response_t *resp) {
    cJSON *root = cJSON_Parse(line);
    cJSON *method = root ? cJSON_GetObjectItem(root, "method") : NULL;
    cJSON *params = root ? cJSON_GetObjectItem(root, "params") : NULL;
    const char *m = cJSON_IsString(method) ? method->valuestring : "";
    if (strcmp(m, "test_set_confirm") == 0 && params) {
        confirm_answer = cJSON_IsTrue(cJSON_GetObjectItem(params, "approve"));
        protocol_success(resp, id, "{\"ok\":true}");
    } else if (strcmp(m, "test_cut_during_policy_write") == 0) {
        /* Power lost after the sector erase and before the write completes. */
        fail_next_flash_write = true;
        protocol_success(resp, id, "{\"ok\":true}");
    } else if (strcmp(m, "test_reboot_signer") == 0) {
        /* Signing sessions live only in RAM, so a reboot ends them. */
        frost_signer_cleanup();
        protocol_success(resp, id, "{\"ok\":true}");
    } else if (strcmp(m, "test_plant_share") == 0 && params) {
        /* Bytes written as they are, as firmware before protocol 2 stored them. */
        cJSON *group = cJSON_GetObjectItem(params, "group");
        cJSON *hex = cJSON_GetObjectItem(params, "share");
        if (cJSON_IsString(group) && cJSON_IsString(hex) &&
            storage_save_share(group->valuestring, hex->valuestring) == STORAGE_OK) {
            protocol_success(resp, id, "{\"ok\":true}");
        } else {
            protocol_error(resp, id, PROTOCOL_ERR_PARAMS, "bad share");
        }
    } else if (strcmp(m, "test_read_share") == 0 && params) {
        cJSON *group = cJSON_GetObjectItem(params, "group");
        static char hex[STORAGE_SHARE_LEN * 2 + 1], result[STORAGE_SHARE_LEN * 2 + 32];
        if (cJSON_IsString(group) &&
            storage_load_share(group->valuestring, hex, sizeof(hex)) == 0) {
            snprintf(result, sizeof(result), "{\"share\":\"%s\"}", hex);
            protocol_success(resp, id, result);
        } else {
            protocol_error(resp, id, PROTOCOL_ERR_SHARE, "Share not found");
        }
    } else if (strcmp(m, "test_fail_share_load") == 0 && params) {
        test_fail_share_load(params, id, resp);
    } else if (strcmp(m, "test_migrate_shares") == 0) {
        /* What unlock runs on the device. */
        int migrated = 0, unmigratable = 0;
        int ret = frost_signer_migrate_shares(&migrated, &unmigratable);
        char result[96];
        snprintf(result, sizeof(result), "{\"status\":%d,\"migrated\":%d,\"unmigratable\":%d}", ret,
                 migrated, unmigratable);
        protocol_success(resp, id, result);
    } else if (strcmp(m, "test_cut_before_pin_raise") == 0) {
        /* Power lost after the bundle is written and before the pin is raised. */
        fail_next_pin_write = true;
        protocol_success(resp, id, "{\"ok\":true}");
    } else if (strcmp(m, "test_boot_policy") == 0) {
        policy_raise_lagging_pin();
        protocol_success(resp, id, "{\"ok\":true}");
    } else if (strcmp(m, "test_fail_pin_read") == 0 && params) {
        fail_pin_read = cJSON_IsTrue(cJSON_GetObjectItem(params, "fail"));
        protocol_success(resp, id, "{\"ok\":true}");
    } else if (strcmp(m, "test_erase_policy_sector") == 0) {
        memset(policy_flash, 0xFF, 4096);
        protocol_success(resp, id, "{\"ok\":true}");
    } else if (strcmp(m, "test_install_legacy_bundle") == 0 && params) {
        /* A bundle stored by firmware that predates the pin record. */
        cJSON *hex = cJSON_GetObjectItem(params, "bundle");
        size_t written = 0;
        memset(policy_flash, 0xFF, 4096);
        if (cJSON_IsString(hex) &&
            wally_hex_to_bytes(hex->valuestring, policy_flash, sizeof(policy_bundle_t), &written) ==
                WALLY_OK) {
            protocol_success(resp, id, "{\"ok\":true}");
        } else {
            protocol_error(resp, id, PROTOCOL_ERR_PARAMS, "bad bundle");
        }
    } else if (strcmp(m, "test_advance_clock") == 0 && params) {
        cJSON *ms = cJSON_GetObjectItem(params, "ms");
        sign_approval_test_advance_ms(cJSON_IsNumber(ms) ? (uint32_t)ms->valuedouble : 0);
        protocol_success(resp, id, "{\"ok\":true}");
    } else if (strcmp(m, "test_corrupt_policy") == 0) {
        policy_flash[sizeof(policy_bundle_t) - 1] ^= 0x01;
        protocol_success(resp, id, "{\"ok\":true}");
    } else if (strcmp(m, "test_confirm_log") == 0) {
        char key_hex[65], result[128];
        for (int i = 0; i < 32; i++) {
            snprintf(key_hex + 2 * i, 3, "%02x", confirm_last_key[i]);
        }
        snprintf(result, sizeof(result),
                 "{\"prompts\":%d,\"last_key\":\"%s\",\"saved\":%d,\"save_failed\":%d}",
                 confirm_prompts, key_hex, pin_reports_ok, pin_reports_failed);
        protocol_success(resp, id, result);
    } else if (strcmp(m, "test_set_sighash") == 0 && params) {
        set_sighash(params, id, resp);
    } else if (strcmp(m, "test_finalize") == 0 && params) {
        finalize(params, id, resp);
    } else if (strcmp(m, "test_make_psbt") == 0 && params) {
        make_psbt(params, id, resp);
    } else {
        protocol_error(resp, id, PROTOCOL_ERR_METHOD, "Unknown method");
    }
    resp->id = id;
    cJSON_Delete(root);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    memset(policy_flash, 0xFF, sizeof(policy_flash));
    if (rng_init() != 0 || ftr_init(rng_fill_checked, rng_is_healthy_secure) != 0 ||
        ftr_task_start() != 0 || policy_init() != 0 || frost_signer_init() != 0 ||
        bitcoin_rpc_init() != 0) {
        fprintf(stderr, "device init failed\n");
        return 1;
    }
    policy_raise_lagging_pin();

    static char line[PROTOCOL_MAX_MESSAGE_LEN];
    static char out[PROTOCOL_MAX_MESSAGE_LEN];
    static rpc_request_t req;
    static rpc_response_t resp;
    while (fgets(line, sizeof(line), stdin)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (!line[0]) {
            continue;
        }
        memset(&req, 0, sizeof(req));
        memset(&resp, 0, sizeof(resp));
        int parsed = protocol_parse_request(line, &req);
        resp.id = req.id;
        frost_signer_cleanup_stale();
        if (parsed != 0) {
            protocol_error(&resp, req.id, PROTOCOL_ERR_PARSE, "Parse error");
        } else if (req.method == RPC_METHOD_UNKNOWN) {
            handle_test_method(line, req.id, &resp);
        } else {
            switch (req.method) {
            case RPC_METHOD_PING: {
                char result[64];
                snprintf(result, sizeof(result), "{\"version\":\"native\",\"protocol_version\":%d}",
                         PROTOCOL_API_VERSION);
                protocol_success(&resp, req.id, result);
                break;
            }
            case RPC_METHOD_IMPORT_SHARE:
                if (req.legacy_share) {
                    protocol_error(&resp, req.id, PROTOCOL_ERR_PARAMS,
                                   "The share field is retired in protocol 2");
                } else {
                    frost_import_share(req.group, req.key_package, req.participants, &resp);
                }
                break;
            case RPC_METHOD_GET_SHARE_PUBKEY:
                frost_get_pubkey(req.group, &resp);
                break;
            case RPC_METHOD_GET_SHARE_INFO:
                frost_get_share_info(req.group, &resp);
                break;
            case RPC_METHOD_FROST_COMMIT:
                frost_commit(req.group, req.session_id, req.message, req.derivation_path,
                             req.derivation_path_len, req.taproot_tweak,
                             req.has_merkle_root ? req.merkle_root : NULL, &resp);
                break;
            case RPC_METHOD_FROST_SIGN:
                frost_sign(req.group, req.session_id, req.signing_package, &resp);
                break;
            case RPC_METHOD_RETIRED:
                protocol_error(&resp, req.id, PROTOCOL_ERR_METHOD,
                               "Method not available in protocol 2");
                break;
            case RPC_METHOD_BITCOIN_PARSE:
                bitcoin_rpc_parse(&req, &resp);
                break;
            case RPC_METHOD_BITCOIN_SIGN:
                bitcoin_rpc_sign(&req, &resp);
                break;
            case RPC_METHOD_POLICY_UPDATE:
                policy_handle_update(&req, &resp);
                break;
            case RPC_METHOD_POLICY_GET:
                policy_handle_get(&req, &resp);
                break;
            default:
                protocol_error(&resp, req.id, PROTOCOL_ERR_METHOD, "Not available in harness");
                break;
            }
        }
        protocol_free_request(&req);
        if (protocol_format_response(&resp, out, sizeof(out)) < 0) {
            fprintf(stdout, "{\"id\":%d,\"error\":{\"code\":-1,\"message\":\"format\"}}\n",
                    resp.id);
        } else {
            fprintf(stdout, "%s\n", out);
        }
        fflush(stdout);
    }
    return 0;
}
