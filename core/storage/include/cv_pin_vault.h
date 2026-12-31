/**
 * @file cv_pin_vault.h
 * @brief PIN verification, hardware-enforced monotonic failed-attempt counter,
 *        exponential backoff, automatic cryptographic wipe, and AES-256-GCM
 *        encrypted seed storage for ColdVault.
 *
 * Defense-in-depth key hierarchy:
 *   PIN + 32-byte Salt --[PBKDF2-HMAC-SHA512, 100k iters]--> pin_key (32B)
 *   pin_key || SE050_secret || ATECC608B_secret --[HKDF-SHA256]-->
 *       vault_kek (32B) || pin_verifier (32B)
 *   AES-256-GCM(key=vault_kek, iv=96-bit TRNG, aad=device_uid||vault_version)
 *       protects the 64-byte BIP-39 master seed inside the encrypted vault_nvs
 *       flash partition.
 */

#ifndef CV_PIN_VAULT_H
#define CV_PIN_VAULT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cv_entropy_bip39.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CV_PIN_MIN_LEN              (8U)
#define CV_PIN_MAX_LEN              (50U)
#define CV_BLIND_PIN_MIN_LEN        (4U)
#define CV_BLIND_PIN_MAX_LEN        (8U)
#define CV_PIN_MAX_ATTEMPTS         (8U)    /**< Automatic cryptographic wipe on 8th failure */

#define CV_VAULT_SALT_LEN           (32U)
#define CV_VAULT_IV_LEN             (12U)   /**< 96-bit GCM nonce */
#define CV_VAULT_TAG_LEN            (16U)   /**< 128-bit GCM auth tag */
#define CV_VAULT_VERIFIER_LEN       (32U)
#define CV_VAULT_SE_SECRET_LEN      (32U)
#define CV_VAULT_DEVICE_UID_LEN     (8U)
#define CV_VAULT_SCHEMA_VERSION     (2U)    /**< 1 was firmware up to 1.3 and is not read any more */
#define CV_VAULT_SCHEMA_IN_SE       (3U)    /**< as 2, but iv, ciphertext and tag are in the secure element */

/**
 * What the vault protects: the seed, and the entropy the words stand for. The
 * entropy is needed only to open a passphrase wallet.
 */
typedef struct {
    uint8_t seed[CV_BIP39_SEED_LEN];
    uint8_t entropy[CV_ENTROPY_256_BYTES];
    uint8_t entropy_len;                     /**< 16 or 32; 0 inside a passphrase wallet */
    uint8_t zero[3];
} cv_secret_t;
#define CV_SECRET_REST              (sizeof(cv_secret_t) - CV_BIP39_SEED_LEN)


typedef enum {
    CV_VAULT_OK = 0,
    CV_VAULT_ERR_INVALID_ARG = -1,
    CV_VAULT_ERR_NOT_PROVISIONED = -2,
    CV_VAULT_ERR_WRONG_PIN = -3,
    CV_VAULT_ERR_BACKOFF_ACTIVE = -4,
    CV_VAULT_ERR_WIPED = -5,
    CV_VAULT_ERR_SE_FAIL = -6,
    CV_VAULT_ERR_STORAGE_FAIL = -7,
    CV_VAULT_ERR_CRYPTO_FAIL = -8,
    CV_VAULT_ERR_AUTH_FAIL = -9,
    CV_VAULT_ERR_WIPE_FAIL = -10     /**< The limit was reached but the erase did not finish */
} cv_vault_err_t;

/**
 * @brief Hardware Secure Element & Storage callbacks for vault key binding and
 *        hardware-enforced monotonic PIN failure counting.
 */
typedef struct {
    /**
     * Derive a 32-byte secret from NXP SE050 (SCP03). Returns 0, 1 if the chip
     * itself refused the PIN, or -1 on any other failure.
     */
    int (*se050_derive_secret)(const uint8_t *pin_key, size_t pin_key_len,
                               uint8_t out_secret[CV_VAULT_SE_SECRET_LEN]);
    /** Derive or fetch a 32-byte hardware-bound secret from Microchip ATECC608B. */
    int (*atecc_derive_secret)(const uint8_t *pin_key, size_t pin_key_len,
                               uint8_t out_secret[CV_VAULT_SE_SECRET_LEN]);
    /** Read ATECC608B hardware monotonic counter 0 (cannot be rolled back). */
    int (*atecc_read_pin_counter)(uint32_t *counter_out);
    /** Increment ATECC608B hardware monotonic counter 0 by 1. */
    int (*atecc_inc_pin_counter)(uint32_t *counter_out);
    /** Cryptographically erase / rotate SE050 & ATECC608B vault slots on wipe. */
    int (*se_wipe_slots)(void);
    /** Fetch unique 8-byte device identifier (STM32 96-bit UID, hashed). */
    int (*get_device_uid)(uint8_t uid_out[CV_VAULT_DEVICE_UID_LEN]);
    /** Monotonic uptime in milliseconds for exponential backoff enforcement. */
    uint64_t (*get_uptime_ms)(void);
    /** TRNG provider used for fresh salt & GCM IV generation. */
    const cv_trng_hal_t *trng;

    /**
     * Vault record storage. Mandatory: cv_vault_init() rejects a HAL without it.
     * nvs_load returns 0 on OK, 1 on NOT_FOUND, -1 on error.
     */
    int (*nvs_load_blob)(void *out, size_t *len_io);
    int (*nvs_save_blob)(const void *in, size_t len);
    int (*nvs_erase)(void);
    /**
     * Optional. Creates the PIN-gated secret inside the secure element for a new
     * wallet, so the element counts and limits the tries itself.
     */
    int (*se_enroll)(const uint8_t *pin_key, size_t pin_key_len);
    /** Optional. 0 if the secure element answers. Asked before a try is counted. */
    int (*se_ready)(void);
    /**
     * Optional, all three or none. Where the key of the unlocked session lives,
     * away from the ciphertext in RAM. On the board: registers the chip itself
     * erases on a tamper event. Without them it is kept in ordinary memory.
     */
    int (*session_key_put)(const uint8_t key[32]);
    int (*session_key_get)(uint8_t key[32]);
    void (*session_key_drop)(void);
    /**
     * Optional, all five or none. Keeps the encrypted secret inside the secure element
     * instead of the vault record: written once per PIN, right after se_enroll, and
     * given out only for the right PIN. Every se_enroll fills a new slot with a number
     * never used before and makes it the current one; se050_derive_secret,
     * se_vault_put, se_vault_get and se_wipe_slots work on the current slot. The vault
     * record says which slot is the wallet's, so saving the record is what changes a PIN.
     */
    int (*se_vault_put)(const uint8_t *in, size_t len);
    int (*se_vault_get)(const uint8_t *pin_key, size_t pin_key_len, uint8_t *out, size_t len);
    uint32_t (*se_slot)(void);
    void (*se_select)(uint32_t slot);
    int (*se_forget)(uint32_t slot);         /**< 0 only if its secret and box are surely gone */
} cv_vault_hal_t;

/** The secret while unlocked: AES-256-GCM under a random key made for this unlock. */
typedef struct {
    uint8_t ciphertext[sizeof(cv_secret_t)];
    uint8_t tag[CV_VAULT_TAG_LEN];
} cv_session_t;

/**
 * @brief Serialized encrypted vault record persisted in encrypted vault_nvs.
 */
typedef struct {
    uint32_t version;
    uint32_t pbkdf2_iters;
    uint32_t counter_baseline;               /**< ATECC608B counter at last valid unlock */
    uint32_t nvs_fail_count;                 /**< Mirror failure count (defense-in-depth) */
    uint8_t  salt[CV_VAULT_SALT_LEN];
    union {
        uint8_t iv[CV_VAULT_IV_LEN];
        struct { uint32_t slot, stale, zero; } se;  /**< version 3: the wallet's slot; the one of an old PIN, still to be erased, or 0 */
    };
    uint8_t  pin_verifier[CV_VAULT_VERIFIER_LEN];
    uint8_t  ciphertext[CV_BIP39_SEED_LEN];
    uint8_t  gcm_tag[CV_VAULT_TAG_LEN];
    uint8_t  rest[CV_SECRET_REST];           /**< ciphertext of the entropy, same tag */
} cv_vault_record_t;

/** What the secure element keeps with version 3. A whole number of AES blocks. */
typedef struct {
    uint8_t iv[CV_VAULT_IV_LEN];
    uint8_t ciphertext[sizeof(cv_secret_t)];
    uint8_t gcm_tag[CV_VAULT_TAG_LEN];
} cv_vault_box_t;
_Static_assert(sizeof(cv_vault_box_t) == 128U, "vault box");

/**
 * @brief Initialize the PIN vault subsystem and bind hardware SE callbacks.
 */
cv_vault_err_t cv_vault_init(const cv_vault_hal_t *hal);

/**
 * @brief Returns true if an encrypted master seed record exists in vault_nvs.
 */
bool cv_vault_is_provisioned(void);

/** OK, NOT_PROVISIONED (nothing stored) or STORAGE_FAIL (stored but unreadable). */
cv_vault_err_t cv_vault_status(void);

/**
 * @brief Compute mandatory exponential backoff delay in milliseconds for
 *        a given number of consecutive failed PIN attempts (1..7).
 */
uint32_t cv_vault_backoff_ms(uint32_t failed_attempts);

/**
 * @brief Provision a new wallet: encrypt the secret with
 *        AES-256-GCM bound to PIN + SE050 + ATECC608B and store in vault_nvs.
 */
cv_vault_err_t cv_vault_provision(
    const char *pin,
    size_t pin_len,
    const cv_secret_t *secret);

/**
 * @brief Give the wallet a new PIN. The caller has just opened it with the old one and
 *        passes what that gave. On any error, and after a power cut at any moment,
 *        the wallet opens with exactly one of the two PINs: the old one until the new
 *        record is saved, the new one from then on.
 */
cv_vault_err_t cv_vault_change_pin(const char *pin, size_t pin_len, const cv_secret_t *secret);

/**
 * @brief Verify user PIN and decrypt the secret into secret_out.
 *
 * Security invariants:
 *  - Pre-checks hardware monotonic counter; wipes immediately if already >= 8.
 *  - Enforces exponential backoff (including across reboots when fails > 0).
 *  - Increments ATECC608B hardware monotonic counter BEFORE PIN verification.
 *  - Uses constant-time verifier comparison with fault-injection double-check.
 *  - Automatically triggers cv_vault_wipe() on the 8th failure.
 */
cv_vault_err_t cv_vault_unlock(
    const char *pin,
    size_t pin_len,
    cv_secret_t *secret_out,
    uint32_t *remaining_attempts,
    uint32_t *backoff_ms_out);

/**
 * @brief Immediately and irreversibly wipe encrypted vault_nvs and SE vault slots.
 */
cv_vault_err_t cv_vault_wipe(void);

/** Encrypt the secret for the time the wallet is unlocked. The caller wipes its copy. */
bool cv_session_seal(cv_session_t *s, const cv_secret_t *secret);
/** Decrypt it for one use. Fails if anything was changed. The caller wipes the result at once. */
bool cv_session_open(const cv_session_t *s, cv_secret_t *out);
/** Forget the key, then the ciphertext. */
void cv_session_drop(cv_session_t *s);

#ifdef __cplusplus
}
#endif

#endif /* CV_PIN_VAULT_H */
