/**
 * @file cv_pin_vault.c
 * @brief PIN verification, hardware monotonic failure counter, exponential
 *        backoff, automatic wipe after 8 failures, and AES-256-GCM vault.
 */

#include "cv_pin_vault.h"

#include <limits.h>
#include <string.h>

#include "mbedtls/gcm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"

/*
 * The PIN is short, so stretching alone cannot protect it: the secret held by
 * the secure element does. The board build lowers this so unlocking stays quick.
 */
#ifndef CV_PIN_PBKDF2_ITERS
#define CV_PIN_PBKDF2_ITERS     (100000U)
#endif
#define CV_KEK_LEN              (32U)

static const uint8_t CV_HKDF_INFO_KEK[]      = "ColdVault-Vault-KEK-v1";
static const uint8_t CV_ATECC_TAG[]          = "ColdVault-ATECC-input-v2";
static const uint8_t CV_HKDF_INFO_VERIFIER[] = "ColdVault-PIN-Verifier-v1";

static const cv_vault_hal_t *g_hal = NULL;
static uint64_t g_next_allowed_unlock_ms = 0U;

uint32_t cv_vault_backoff_ms(uint32_t failed_attempts)
{
    if (failed_attempts == 0U || failed_attempts >= CV_PIN_MAX_ATTEMPTS) {
        return 0U;
    }
    /* Exponential backoff: 1s, 2s, 4s, 8s, 16s, 32s, 64s */
    return (1000U << (failed_attempts - 1U));
}

static cv_vault_err_t vault_load_record(cv_vault_record_t *rec)
{
    memset(rec, 0, sizeof(*rec));

    if (g_hal != NULL && g_hal->nvs_load_blob != NULL) {
        size_t len = sizeof(*rec);
        int rc = g_hal->nvs_load_blob(rec, &len);
        if (rc == 1) {
            return CV_VAULT_ERR_NOT_PROVISIONED;
        }
        if (rc != 0 || len != sizeof(*rec) ||
            (rec->version != CV_VAULT_SCHEMA_VERSION && rec->version != CV_VAULT_SCHEMA_IN_SE) ||
            rec->pbkdf2_iters < CV_PIN_PBKDF2_ITERS) {
            cv_secure_zeroize(rec, sizeof(*rec));
            return CV_VAULT_ERR_STORAGE_FAIL;
        }
        return CV_VAULT_OK;
    }

    return CV_VAULT_ERR_STORAGE_FAIL;
}

static cv_vault_err_t vault_save_record(const cv_vault_record_t *rec)
{
    if (g_hal != NULL && g_hal->nvs_save_blob != NULL) {
        return (g_hal->nvs_save_blob(rec, sizeof(*rec)) == 0)
                   ? CV_VAULT_OK
                   : CV_VAULT_ERR_STORAGE_FAIL;
    }

    (void)rec;
    return CV_VAULT_ERR_STORAGE_FAIL;
}

/**
 * @brief Build authenticated associated data (AAD) binding the vault ciphertext
 *        to this specific STM32U585 chip UID and vault schema version.
 */
static cv_vault_err_t build_vault_aad(uint32_t version, uint8_t aad_out[12])
{
    uint8_t uid[CV_VAULT_DEVICE_UID_LEN];
    if (g_hal->get_device_uid(uid) != 0) {
        cv_secure_zeroize(uid, sizeof(uid));
        return CV_VAULT_ERR_CRYPTO_FAIL;
    }
    memcpy(aad_out, uid, CV_VAULT_DEVICE_UID_LEN);
    aad_out[8]  = (uint8_t)((version >> 24) & 0xFFU);
    aad_out[9]  = (uint8_t)((version >> 16) & 0xFFU);
    aad_out[10] = (uint8_t)((version >> 8)  & 0xFFU);
    aad_out[11] = (uint8_t)(version         & 0xFFU);
    cv_secure_zeroize(uid, sizeof(uid));
    return CV_VAULT_OK;
}

/**
 * @brief Derive vault KEK (32B) and PIN verifier (32B) from PIN + salt +
 *        both hardware Secure Elements (SE050 + ATECC608B). The stretched PIN is
 *        handed back too: the SE050 wants it again for the vault box.
 */
static cv_vault_err_t derive_vault_keys(
    bool enroll,
    const char *pin,
    size_t pin_len,
    const uint8_t salt[CV_VAULT_SALT_LEN],
    uint32_t pbkdf2_iters,
    uint8_t pin_key[32],
    uint8_t kek_out[CV_KEK_LEN],
    uint8_t verifier_out[CV_VAULT_VERIFIER_LEN])
{
    uint8_t se050_sec[CV_VAULT_SE_SECRET_LEN];
    uint8_t atecc_sec[CV_VAULT_SE_SECRET_LEN];
    uint8_t at_in[32];
    uint8_t ikm[32U + CV_VAULT_SE_SECRET_LEN + CV_VAULT_SE_SECRET_LEN];
    cv_vault_err_t ret = CV_VAULT_ERR_CRYPTO_FAIL;

    memset(pin_key, 0, 32U);
    memset(se050_sec, 0, sizeof(se050_sec));
    memset(atecc_sec, 0, sizeof(atecc_sec));
    memset(at_in, 0, sizeof(at_in));
    memset(ikm, 0, sizeof(ikm));

    if (pbkdf2_iters < CV_PIN_PBKDF2_ITERS) {
        goto cleanup;
    }

    const mbedtls_md_info_t *sha256_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (sha256_info == NULL) {
        goto cleanup;
    }

    /* 1. Stretch user PIN with PBKDF2-HMAC-SHA512 */
    if (mbedtls_pkcs5_pbkdf2_hmac_ext(
            MBEDTLS_MD_SHA512,
            (const unsigned char *)pin, pin_len,
            salt, CV_VAULT_SALT_LEN,
            pbkdf2_iters,
            32U,
            pin_key) != 0) {
        goto cleanup;
    }

    /* 2. Mix with both hardware Secure Elements (defense-in-depth) */
    if (enroll && g_hal->se_enroll != NULL &&
        g_hal->se_enroll(pin_key, 32U) != 0) {
        ret = CV_VAULT_ERR_SE_FAIL;
        goto cleanup;
    }
    int se_rc = g_hal->se050_derive_secret(pin_key, 32U, se050_sec);
    if (se_rc != 0) {
        ret = (se_rc == 1) ? CV_VAULT_ERR_WRONG_PIN : CV_VAULT_ERR_SE_FAIL;
        goto cleanup;
    }
    /* The ATECC608B is asked in the clear, so it gets a value that says nothing about
     * the PIN to anyone who lacks the SE050's secret. */
    if (mbedtls_hkdf(sha256_info, se050_sec, sizeof(se050_sec),
                            pin_key, 32U,
                            CV_ATECC_TAG, sizeof(CV_ATECC_TAG) - 1U,
                            at_in, sizeof(at_in)) != 0) {
        goto cleanup;
    }
    if (g_hal->atecc_derive_secret(at_in, sizeof(at_in), atecc_sec) != 0) {
        ret = CV_VAULT_ERR_SE_FAIL;
        goto cleanup;
    }

    memcpy(ikm, pin_key, 32U);
    memcpy(ikm + 32U, se050_sec, sizeof(se050_sec));
    memcpy(ikm + 32U + CV_VAULT_SE_SECRET_LEN, atecc_sec, sizeof(atecc_sec));

    /* 3. Domain-separated HKDF-SHA256 for KEK and PIN verifier */
    if (mbedtls_hkdf(sha256_info, salt, CV_VAULT_SALT_LEN,
                     ikm, sizeof(ikm),
                     CV_HKDF_INFO_KEK, sizeof(CV_HKDF_INFO_KEK) - 1U,
                     kek_out, CV_KEK_LEN) != 0) {
        goto cleanup;
    }

    if (mbedtls_hkdf(sha256_info, salt, CV_VAULT_SALT_LEN,
                     ikm, sizeof(ikm),
                     CV_HKDF_INFO_VERIFIER, sizeof(CV_HKDF_INFO_VERIFIER) - 1U,
                     verifier_out, CV_VAULT_VERIFIER_LEN) != 0) {
        goto cleanup;
    }

    ret = CV_VAULT_OK;

cleanup:
    cv_secure_zeroize(se050_sec, sizeof(se050_sec));
    cv_secure_zeroize(atecc_sec, sizeof(atecc_sec));
    cv_secure_zeroize(at_in, sizeof(at_in));
    cv_secure_zeroize(ikm, sizeof(ikm));
    if (ret != CV_VAULT_OK) {
        cv_secure_zeroize(pin_key, 32U);
        cv_secure_zeroize(kek_out, CV_KEK_LEN);
        cv_secure_zeroize(verifier_out, CV_VAULT_VERIFIER_LEN);
    }
    return ret;
}

cv_vault_err_t cv_vault_init(const cv_vault_hal_t *hal)
{
    if (hal == NULL || hal->se050_derive_secret == NULL ||
        hal->atecc_derive_secret == NULL || hal->atecc_read_pin_counter == NULL ||
        hal->atecc_inc_pin_counter == NULL || hal->se_wipe_slots == NULL ||
        hal->get_device_uid == NULL || hal->get_uptime_ms == NULL ||
        hal->trng == NULL || hal->nvs_load_blob == NULL ||
        hal->nvs_save_blob == NULL || hal->nvs_erase == NULL ||
        (hal->se_vault_put == NULL) != (hal->se_vault_get == NULL) ||
        (hal->se_vault_put == NULL) != (hal->se_slot == NULL) ||
        (hal->se_vault_put == NULL) != (hal->se_select == NULL) ||
        (hal->se_vault_put == NULL) != (hal->se_forget == NULL)) {
        return CV_VAULT_ERR_INVALID_ARG;
    }

    g_hal = hal;
    g_next_allowed_unlock_ms = 0U;
    return CV_VAULT_OK;
}

cv_vault_err_t cv_vault_status(void)
{
    cv_vault_record_t rec;
    cv_vault_err_t rc = vault_load_record(&rec);
    cv_secure_zeroize(&rec, sizeof(rec));
    return rc;
}

bool cv_vault_is_provisioned(void) { return cv_vault_status() == CV_VAULT_OK; }

/** Erase after too many tries. Only a finished erase may be reported as one. */
static cv_vault_err_t wipe_result(void)
{
    return (cv_vault_wipe() == CV_VAULT_OK) ? CV_VAULT_ERR_WIPED : CV_VAULT_ERR_WIPE_FAIL;
}

/** Points the secure element at this wallet's slot. */
static void select_slot(const cv_vault_record_t *rec)
{
    if (rec->version == CV_VAULT_SCHEMA_IN_SE && g_hal->se_select != NULL) { g_hal->se_select(rec->se.slot); }
}

/** Encrypts the secret under a PIN and saves it. replaces: 0, or the slot that this one takes over from. */
static cv_vault_err_t vault_store(
    const char *pin,
    size_t pin_len,
    const cv_secret_t *secret,
    uint32_t replaces)
{
    if (g_hal == NULL || pin == NULL || secret == NULL ||
        pin_len < CV_PIN_MIN_LEN || pin_len > CV_PIN_MAX_LEN) {
        return CV_VAULT_ERR_INVALID_ARG;
    }

    cv_vault_record_t rec;
    memset(&rec, 0, sizeof(rec));

    uint8_t pin_key[32];
    uint8_t kek[CV_KEK_LEN];
    uint8_t aad[12];
    uint8_t iv_entropy[CV_ENTROPY_128_BYTES];
    uint8_t ct[sizeof(cv_secret_t)];
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    cv_vault_err_t ret = CV_VAULT_ERR_CRYPTO_FAIL;

    memset(pin_key, 0, sizeof(pin_key));
    memset(kek, 0, sizeof(kek));
    memset(aad, 0, sizeof(aad));
    memset(iv_entropy, 0, sizeof(iv_entropy));

    /* Read current ATECC608B monotonic counter as baseline */
    uint32_t hw_counter = 0U;
    if (g_hal->atecc_read_pin_counter(&hw_counter) != 0) {
        ret = CV_VAULT_ERR_SE_FAIL;
        goto cleanup;
    }

    /* Generate fresh 32-byte salt and 12-byte GCM IV from all 3 hardware TRNGs */
    if (cv_generate_conditioned_entropy(g_hal->trng, NULL, 0U,
                                        rec.salt, sizeof(rec.salt)) != CV_CRYPTO_OK ||
        cv_generate_conditioned_entropy(g_hal->trng, NULL, 0U,
                                        iv_entropy, sizeof(iv_entropy)) != CV_CRYPTO_OK) {
        goto cleanup;
    }
    memcpy(rec.iv, iv_entropy, CV_VAULT_IV_LEN);

    rec.version = (g_hal->se_vault_put != NULL) ? CV_VAULT_SCHEMA_IN_SE : CV_VAULT_SCHEMA_VERSION;
    rec.pbkdf2_iters = CV_PIN_PBKDF2_ITERS;
    rec.counter_baseline = hw_counter;
    rec.nvs_fail_count = 0U;

    ret = derive_vault_keys(true, pin, pin_len, rec.salt, rec.pbkdf2_iters,
                            pin_key, kek, rec.pin_verifier);
    if (ret != CV_VAULT_OK) {
        goto cleanup;
    }

    ret = build_vault_aad(rec.version, aad);
    if (ret != CV_VAULT_OK) {
        goto cleanup;
    }

    if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, kek, CV_KEK_LEN * 8U) != 0 ||
        mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT,
                                  sizeof(ct),
                                  rec.iv, sizeof(rec.iv),
                                  aad, sizeof(aad),
                                  (const uint8_t *)secret, ct,
                                  sizeof(rec.gcm_tag), rec.gcm_tag) != 0) {
        ret = CV_VAULT_ERR_CRYPTO_FAIL;
        goto cleanup;
    }

    if (rec.version == CV_VAULT_SCHEMA_IN_SE) {
        /* Read back through the PIN before the record makes this a wallet: a power
         * cut or a bad write until then leaves an empty device, and the words. */
        cv_vault_box_t box, back;
        memcpy(box.iv, rec.iv, sizeof(box.iv));
        memcpy(box.ciphertext, ct, sizeof(box.ciphertext));
        memcpy(box.gcm_tag, rec.gcm_tag, sizeof(box.gcm_tag));
        memset(&back, 0, sizeof(back));
        if (g_hal->se_vault_put((const uint8_t *)&box, sizeof(box)) != 0 ||
            g_hal->se_vault_get(pin_key, sizeof(pin_key), (uint8_t *)&back, sizeof(back)) != 0 ||
            memcmp(&box, &back, sizeof(box)) != 0) {
            ret = CV_VAULT_ERR_SE_FAIL;
            goto cleanup;
        }
        rec.se.slot = g_hal->se_slot();
        rec.se.stale = replaces;
        rec.se.zero = 0U;
        memset(rec.gcm_tag, 0, sizeof(rec.gcm_tag));
    } else {
        memcpy(rec.ciphertext, ct, sizeof(rec.ciphertext));
        memcpy(rec.rest, ct + sizeof(rec.ciphertext), sizeof(rec.rest));
    }

    ret = vault_save_record(&rec);

cleanup:
    mbedtls_gcm_free(&gcm);
    cv_secure_zeroize(pin_key, sizeof(pin_key));
    cv_secure_zeroize(kek, sizeof(kek));
    cv_secure_zeroize(aad, sizeof(aad));
    cv_secure_zeroize(iv_entropy, sizeof(iv_entropy));
    cv_secure_zeroize(&rec, sizeof(rec));
    return ret;
}

cv_vault_err_t cv_vault_provision(
    const char *pin,
    size_t pin_len,
    const cv_secret_t *secret)
{
    if (g_hal != NULL && g_hal->se_vault_put != NULL) { (void)g_hal->se_wipe_slots(); }   /* what an earlier attempt left */
    return vault_store(pin, pin_len, secret, 0U);
}

cv_vault_err_t cv_vault_change_pin(const char *pin, size_t pin_len, const cv_secret_t *secret)
{
    cv_vault_record_t rec;
    if (g_hal == NULL) {
        return CV_VAULT_ERR_INVALID_ARG;
    }
    cv_vault_err_t ret = vault_load_record(&rec);
    if (ret != CV_VAULT_OK) {
        return ret;
    }
    if (rec.version != CV_VAULT_SCHEMA_IN_SE) {
        cv_secure_zeroize(&rec, sizeof(rec));
        return vault_store(pin, pin_len, secret, 0U);
    }
    const uint32_t old = rec.se.slot;
    if (rec.se.stale != 0U && g_hal->se_forget(rec.se.stale) != 0) {
        cv_secure_zeroize(&rec, sizeof(rec));
        return CV_VAULT_ERR_SE_FAIL;                   /* there is room for only one leftover */
    }
    ret = vault_store(pin, pin_len, secret, old);
    const uint32_t made = g_hal->se_slot();

    /* Only the stored record decides which PIN it is now, whatever the calls returned. */
    cv_vault_err_t rc = vault_load_record(&rec);
    if (rc != CV_VAULT_OK) {
        g_hal->se_select(old);                         /* unreadable: erase nothing */
        ret = rc;
    } else if (rec.se.slot == old) {
        g_hal->se_select(old);
        if (made != old) { (void)g_hal->se_forget(made); }
        if (ret == CV_VAULT_OK) { ret = CV_VAULT_ERR_STORAGE_FAIL; }
    } else {
        g_hal->se_select(rec.se.slot);
        ret = CV_VAULT_OK;
        if (g_hal->se_forget(old) == 0) {
            rec.se.stale = 0U;
            (void)vault_save_record(&rec);             /* if not, the next unlock does it */
        }
    }
    cv_secure_zeroize(&rec, sizeof(rec));
    return ret;
}

static cv_vault_err_t handle_failed_unlock(
    uint32_t effective_fails,
    cv_vault_err_t fail_code,
    uint32_t *remaining_attempts,
    uint32_t *backoff_ms_out)
{
    if (effective_fails >= CV_PIN_MAX_ATTEMPTS) {
        if (remaining_attempts != NULL) {
            *remaining_attempts = 0U;
        }
        if (backoff_ms_out != NULL) {
            *backoff_ms_out = 0U;
        }
        return wipe_result();
    }

    uint32_t delay_ms = cv_vault_backoff_ms(effective_fails);
    g_next_allowed_unlock_ms = g_hal->get_uptime_ms() + delay_ms;
    if (remaining_attempts != NULL) {
        *remaining_attempts = CV_PIN_MAX_ATTEMPTS - effective_fails;
    }
    if (backoff_ms_out != NULL) {
        *backoff_ms_out = delay_ms;
    }
    return fail_code;
}

cv_vault_err_t cv_vault_unlock(
    const char *pin,
    size_t pin_len,
    cv_secret_t *secret_out,
    uint32_t *remaining_attempts,
    uint32_t *backoff_ms_out)
{
    if (g_hal == NULL || pin == NULL || secret_out == NULL ||
        pin_len < CV_PIN_MIN_LEN || pin_len > CV_PIN_MAX_LEN) {
        return CV_VAULT_ERR_INVALID_ARG;
    }

    /* Enforce active exponential backoff window */
    uint64_t now_ms = g_hal->get_uptime_ms();
    if (now_ms < g_next_allowed_unlock_ms) {
        if (backoff_ms_out != NULL) {
            *backoff_ms_out = (uint32_t)(g_next_allowed_unlock_ms - now_ms);
        }
        return CV_VAULT_ERR_BACKOFF_ACTIVE;
    }

    cv_vault_record_t rec;
    cv_vault_err_t ret = vault_load_record(&rec);
    if (ret != CV_VAULT_OK) {
        cv_secure_zeroize(&rec, sizeof(rec));
        return ret;
    }

    uint8_t pin_key[32];
    select_slot(&rec);
    uint8_t kek[CV_KEK_LEN];
    uint8_t computed_verifier[CV_VAULT_VERIFIER_LEN];
    uint8_t aad[12];
    uint8_t ct[sizeof(cv_secret_t)];
    uint8_t iv[CV_VAULT_IV_LEN], tag[CV_VAULT_TAG_LEN];
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);

    memset(pin_key, 0, sizeof(pin_key));
    memset(kek, 0, sizeof(kek));
    memset(computed_verifier, 0, sizeof(computed_verifier));
    memset(aad, 0, sizeof(aad));

    /*
     * PRE-CHECK (Anti-Power-Cut-Before-Wipe & Anti-Reboot-Backoff-Bypass):
     * Read ATECC608B monotonic counter before attempting verification.
     * If failures have already reached CV_PIN_MAX_ATTEMPTS (e.g. power cut
     * right after the 8th increment before wipe completed), wipe immediately.
     */
    uint32_t pre_hw_counter = 0U;
    if (g_hal->atecc_read_pin_counter(&pre_hw_counter) != 0) {
        ret = CV_VAULT_ERR_SE_FAIL;
        goto cleanup;
    }

    if (pre_hw_counter < rec.counter_baseline) {
        /* Impossible on hardware monotonic counter -> NVS tampered */
        if (remaining_attempts != NULL) {
            *remaining_attempts = 0U;
        }
        if (backoff_ms_out != NULL) {
            *backoff_ms_out = 0U;
        }
        ret = wipe_result();
        goto cleanup;
    }

    uint32_t pre_hw_fails = pre_hw_counter - rec.counter_baseline;
    uint32_t pre_effective_fails = (pre_hw_fails > rec.nvs_fail_count)
                                       ? pre_hw_fails
                                       : rec.nvs_fail_count;
    if (pre_effective_fails >= CV_PIN_MAX_ATTEMPTS) {
        if (remaining_attempts != NULL) {
            *remaining_attempts = 0U;
        }
        if (backoff_ms_out != NULL) {
            *backoff_ms_out = 0U;
        }
        ret = wipe_result();
        goto cleanup;
    }

    /* Enforce reboot backoff if prior failures exist and device just booted */
    if (pre_effective_fails > 0U && g_next_allowed_unlock_ms == 0U) {
        uint32_t boot_delay = cv_vault_backoff_ms(pre_effective_fails);
        if (now_ms < (uint64_t)boot_delay) {
            g_next_allowed_unlock_ms = (uint64_t)boot_delay;
            if (backoff_ms_out != NULL) {
                *backoff_ms_out = (uint32_t)(g_next_allowed_unlock_ms - now_ms);
            }
            if (remaining_attempts != NULL) {
                *remaining_attempts = CV_PIN_MAX_ATTEMPTS - pre_effective_fails;
            }
            ret = CV_VAULT_ERR_BACKOFF_ACTIVE;
            goto cleanup;
        }
    }

    /*
     * A dead or loose SE050 must not eat the owner's tries: eight of them would
     * erase the wallet although every PIN was right. This reveals nothing.
     */
    if (g_hal->se_ready != NULL && g_hal->se_ready() != 0) {
        ret = CV_VAULT_ERR_SE_FAIL;
        goto cleanup;
    }

    /*
     * ANTI-GLITCH / ANTI-ROLLBACK INVARIANT:
     * Increment the hardware ATECC608B monotonic counter BEFORE checking the PIN.
     * Even if an attacker cuts power mid-verification, the hardware counter has
     * already advanced and cannot be rolled back by restoring a flash dump.
     */
    uint32_t hw_counter = 0U;
    if (g_hal->atecc_inc_pin_counter(&hw_counter) != 0) {
        ret = CV_VAULT_ERR_SE_FAIL;
        goto cleanup;
    }

    uint32_t hw_fails = (hw_counter >= rec.counter_baseline)
                            ? (hw_counter - rec.counter_baseline)
                            : CV_PIN_MAX_ATTEMPTS;
    uint32_t nvs_next = (rec.nvs_fail_count < UINT32_MAX)
                            ? (rec.nvs_fail_count + 1U)
                            : UINT32_MAX;
    uint32_t effective_fails = (hw_fails > nvs_next) ? hw_fails : nvs_next;

    /* Persist incremented mirror count before verifying; fail closed on error */
    rec.nvs_fail_count = effective_fails;
    if (vault_save_record(&rec) != CV_VAULT_OK) {
        ret = CV_VAULT_ERR_STORAGE_FAIL;
        goto cleanup;
    }

    /* Derive candidate KEK and PIN verifier */
    ret = derive_vault_keys(false, pin, pin_len, rec.salt, rec.pbkdf2_iters,
                            pin_key, kek, computed_verifier);
    if (ret == CV_VAULT_ERR_WRONG_PIN) {
        ret = handle_failed_unlock(effective_fails, CV_VAULT_ERR_WRONG_PIN,
                                   remaining_attempts, backoff_ms_out);
        goto cleanup;
    }
    if (ret != CV_VAULT_OK) {
        goto cleanup;
    }

    /* Constant-time verification with fault-injection hardened double-check */
    volatile uint32_t match_1 =
        (cv_ct_memcmp(computed_verifier, rec.pin_verifier, CV_VAULT_VERIFIER_LEN) == 0)
            ? CV_FI_TRUE
            : CV_FI_FALSE;
    cv_fi_delay();
    volatile uint32_t match_2 =
        (cv_ct_memcmp(computed_verifier, rec.pin_verifier, CV_VAULT_VERIFIER_LEN) == 0)
            ? CV_FI_TRUE
            : CV_FI_FALSE;

    if (match_1 != CV_FI_TRUE || match_2 != CV_FI_TRUE) {
        ret = handle_failed_unlock(effective_fails, CV_VAULT_ERR_WRONG_PIN,
                                   remaining_attempts, backoff_ms_out);
        goto cleanup;
    }

    /* PIN verified: authenticate & decrypt the secret with AES-256-GCM */
    memset(secret_out, 0, sizeof(*secret_out));
    if (rec.version == CV_VAULT_SCHEMA_IN_SE) {
        cv_vault_box_t box;
        if (g_hal->se_vault_get == NULL ||
            g_hal->se_vault_get(pin_key, sizeof(pin_key), (uint8_t *)&box, sizeof(box)) != 0) {
            /* The PIN was right, so a chip that fails here must not cost a try. */
            rec.counter_baseline = hw_counter;
            rec.nvs_fail_count = 0U;
            (void)vault_save_record(&rec);
            ret = CV_VAULT_ERR_SE_FAIL;
            goto cleanup;
        }
        memcpy(iv, box.iv, sizeof(iv));
        memcpy(ct, box.ciphertext, sizeof(ct));
        memcpy(tag, box.gcm_tag, sizeof(tag));
    } else {
        memcpy(iv, rec.iv, sizeof(iv));
        memcpy(ct, rec.ciphertext, sizeof(rec.ciphertext));
        memcpy(ct + sizeof(rec.ciphertext), rec.rest, sizeof(rec.rest));
        memcpy(tag, rec.gcm_tag, sizeof(tag));
    }
    ret = build_vault_aad(rec.version, aad);
    if (ret != CV_VAULT_OK) {
        goto cleanup;
    }

    if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, kek, CV_KEK_LEN * 8U) != 0 ||
        mbedtls_gcm_auth_decrypt(&gcm,
                                 sizeof(ct),
                                 iv, sizeof(iv),
                                 aad, sizeof(aad),
                                 tag, sizeof(tag),
                                 ct, (uint8_t *)secret_out) != 0) {
        cv_secure_zeroize(secret_out, sizeof(*secret_out));
        ret = handle_failed_unlock(effective_fails, CV_VAULT_ERR_AUTH_FAIL,
                                   remaining_attempts, backoff_ms_out);
        goto cleanup;
    }

    /* A power cut after a PIN change can leave the old PIN's slot behind */
    if (rec.version == CV_VAULT_SCHEMA_IN_SE && rec.se.stale != 0U && g_hal->se_forget(rec.se.stale) == 0) {
        rec.se.stale = 0U;
    }

    /* Reset failure baseline on valid unlock */
    rec.counter_baseline = hw_counter;
    rec.nvs_fail_count = 0U;
    g_next_allowed_unlock_ms = 0U;
    if (vault_save_record(&rec) != CV_VAULT_OK) {
        cv_secure_zeroize(secret_out, sizeof(*secret_out));
        ret = CV_VAULT_ERR_STORAGE_FAIL;
        goto cleanup;
    }

    if (remaining_attempts != NULL) {
        *remaining_attempts = CV_PIN_MAX_ATTEMPTS;
    }
    if (backoff_ms_out != NULL) {
        *backoff_ms_out = 0U;
    }
    ret = CV_VAULT_OK;

cleanup:
    mbedtls_gcm_free(&gcm);
    cv_secure_zeroize(pin_key, sizeof(pin_key));
    cv_secure_zeroize(kek, sizeof(kek));
    cv_secure_zeroize(computed_verifier, sizeof(computed_verifier));
    cv_secure_zeroize(aad, sizeof(aad));
    cv_secure_zeroize(&rec, sizeof(rec));
    return ret;
}

cv_vault_err_t cv_vault_wipe(void)
{
    int nvs_rc = -1;
    uint32_t stale = 0U;
    cv_vault_record_t rec;
    if (g_hal != NULL && vault_load_record(&rec) == CV_VAULT_OK && rec.version == CV_VAULT_SCHEMA_IN_SE) {
        select_slot(&rec);
        stale = rec.se.stale;
    }
    cv_secure_zeroize(&rec, sizeof(rec));
    if (g_hal != NULL && g_hal->nvs_erase != NULL) {
        nvs_rc = g_hal->nvs_erase();
    }

    int se_rc = -1; /* a wipe that cannot reach the secure elements is a failure */
    if (g_hal != NULL && g_hal->se_wipe_slots != NULL) {
        se_rc = g_hal->se_wipe_slots();
    }
    if (stale != 0U && g_hal->se_forget != NULL && g_hal->se_forget(stale) != 0) { se_rc = -1; }

    g_next_allowed_unlock_ms = 0U;

    if (nvs_rc != 0 || se_rc != 0) {
        return CV_VAULT_ERR_STORAGE_FAIL;
    }
    return CV_VAULT_OK;
}

/* ------------------------------------------------------- unlocked session */
static uint8_t g_session_key[32];            /* only where the platform has no better place */

static int key_put(const uint8_t k[32])
{
    if (g_hal != NULL && g_hal->session_key_put != NULL) { return g_hal->session_key_put(k); }
    memcpy(g_session_key, k, sizeof(g_session_key));
    return 0;
}
static int key_get(uint8_t k[32])
{
    if (g_hal != NULL && g_hal->session_key_get != NULL) { return g_hal->session_key_get(k); }
    memcpy(k, g_session_key, sizeof(g_session_key));
    return 0;
}

/* Every key encrypts exactly one message, so a fixed nonce is safe. */
static const uint8_t SESSION_IV[CV_VAULT_IV_LEN] = "cv-session";

bool cv_session_seal(cv_session_t *s, const cv_secret_t *secret)
{
    uint8_t k[32];
    cv_secret_t check;
    mbedtls_gcm_context gcm;
    if (s == NULL || secret == NULL) { return false; }
    cv_session_drop(s);
    mbedtls_gcm_init(&gcm);
    bool ok = cv_platform_random(k, sizeof(k)) == 0 &&
              mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, k, 256U) == 0 &&
              mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, sizeof(*secret), SESSION_IV, sizeof(SESSION_IV), NULL, 0U,
                                        (const uint8_t *)secret, s->ciphertext, sizeof(s->tag), s->tag) == 0 &&
              key_put(k) == 0;
    mbedtls_gcm_free(&gcm);
    cv_secure_zeroize(k, sizeof(k));
    /* Read back through the same way every later use takes. */
    ok = ok && cv_session_open(s, &check) && cv_ct_memcmp((const uint8_t *)&check, (const uint8_t *)secret, sizeof(check)) == 0;
    cv_secure_zeroize(&check, sizeof(check));
    if (!ok) { cv_session_drop(s); }
    return ok;
}

bool cv_session_open(const cv_session_t *s, cv_secret_t *out)
{
    uint8_t k[32];
    mbedtls_gcm_context gcm;
    if (s == NULL || out == NULL) { return false; }
    mbedtls_gcm_init(&gcm);
    bool ok = key_get(k) == 0 && mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, k, 256U) == 0 &&
              mbedtls_gcm_auth_decrypt(&gcm, sizeof(*out), SESSION_IV, sizeof(SESSION_IV), NULL, 0U,
                                       s->tag, sizeof(s->tag), s->ciphertext, (uint8_t *)out) == 0;
    mbedtls_gcm_free(&gcm);
    cv_secure_zeroize(k, sizeof(k));
    if (!ok) { cv_secure_zeroize(out, sizeof(*out)); }
    return ok;
}

void cv_session_drop(cv_session_t *s)
{
    if (g_hal != NULL && g_hal->session_key_drop != NULL) { g_hal->session_key_drop(); }
    cv_secure_zeroize(g_session_key, sizeof(g_session_key));
    if (s != NULL) { cv_secure_zeroize(s, sizeof(*s)); }
}
