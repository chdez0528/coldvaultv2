/**
 * @file cv_wallet_fsm.h
 * @brief Main ColdVault hardware wallet finite state machine.
 *
 * State transitions:
 *   BOOT_VERIFY ---> ONBOARDING (if unprovisioned) ---> LOCKED
 *               ---> LOCKED     (if provisioned)
 *   LOCKED      ---> IDLE       (valid PIN via cv_vault_unlock)
 *               ---> WIPED      (8 failed PIN attempts)
 *   IDLE        ---> REVIEW_TX  (host sends unsigned tx; parsed & validated)
 *               ---> LOCKED     (manual lock or 5-min inactivity timeout)
 *   REVIEW_TX   ---> SIGNING    (ONLY after all clear-sign pages viewed AND
 *                                physical SW3 held >= 1500 ms)
 *               ---> IDLE       (user cancel or 2-min review timeout)
 *   SIGNING     ---> IDLE       (ephemeral key wiped immediately after sign)
 *   WIPED       ---> ONBOARDING (user acknowledges wipe & starts fresh)
 */

#ifndef CV_WALLET_FSM_H
#define CV_WALLET_FSM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cv_coin_registry.h"
#include "cv_entropy_bip39.h"
#include "cv_pin_vault.h"
#include "cv_ui_flow.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CV_FSM_MAX_TX_BYTES     (2048U)

typedef enum {
    CV_STATE_BOOT_VERIFY = 0,
    CV_STATE_ONBOARDING,
    CV_STATE_LOCKED,
    CV_STATE_IDLE,
    CV_STATE_REVIEW_TX,
    CV_STATE_SIGNING,
    CV_STATE_WIPED
} cv_wallet_state_t;

typedef enum {
    CV_EVT_BOOT_OK = 0,
    CV_EVT_BOOT_FAIL,
    CV_EVT_PROVISION_COMPLETE,
    CV_EVT_PIN_SUBMIT,
    CV_EVT_HOST_TX_REQUEST,
    CV_EVT_BTN_UP,            /**< SW1 (PH3) short press */
    CV_EVT_BTN_DOWN,          /**< SW2 (PB4) short press */
    CV_EVT_BTN_CONFIRM_HOLD,  /**< SW3 (PB5) held >= CV_BTN_CONFIRM_HOLD_MS */
    CV_EVT_BTN_CANCEL,        /**< Cancel / reject action */
    CV_EVT_LOCK_NOW,
    CV_EVT_TICK               /**< Periodic tick for auto-lock & review timeout */
} cv_fsm_event_type_t;

typedef struct {
    uint16_t coin_id;
    uint32_t path[CV_MAX_DERIVATION_DEPTH];
    size_t   path_len;
    uint8_t  raw_tx[CV_FSM_MAX_TX_BYTES];
    size_t   raw_tx_len;
} cv_tx_request_t;

typedef struct {
    cv_fsm_event_type_t type;
    uint64_t            now_ms;
    union {
        struct {
            const char *pin;
            size_t      pin_len;
        } pin_input;
        const cv_tx_request_t *tx_req;
        uint32_t               hold_duration_ms;
    } data;
} cv_fsm_event_t;

/**
 * @brief UI & Host transport callbacks driven by the FSM.
 */
typedef struct {
    void (*ui_show_state)(cv_wallet_state_t state, const char *status_msg);
    void (*ui_show_clear_sign_page)(const cv_clear_sign_summary_t *summary,
                                    uint8_t page_idx,
                                    uint8_t total_pages,
                                    bool ready_to_sign);
    void (*host_send_signature)(uint16_t coin_id, const uint8_t *sig, size_t sig_len);
    void (*host_send_error)(int err_code, const char *reason);
} cv_fsm_callbacks_t;

/**
 * @brief ColdVault FSM runtime context.
 *        The seed is held ONLY while unlocked, encrypted, and wiped on lock/timeout/wipe.
 */
typedef struct {
    cv_wallet_state_t        state;
    const cv_fsm_callbacks_t *cb;

    /* Session state (wiped whenever leaving IDLE/REVIEW_TX/SIGNING) */
    cv_session_t             session;              /**< Encrypted; opened only inside one operation */
    bool                     hidden;               /**< A passphrase wallet is open */
    bool                     seed_loaded;
    uint64_t                 last_activity_ms;

    /* Active transaction review state */
    cv_tx_request_t          pending_tx;
    uint8_t                  pending_digest[32];
    cv_clear_sign_summary_t  pending_summary;
    const cv_coin_adapter_t *pending_adapter;
    uint64_t                 review_started_ms;
    uint8_t                  review_page;
    uint8_t                  review_total_pages;
    uint8_t                  highest_page_viewed;
    bool                     all_fields_viewed;

    /* Mandatory interactive first-time setup & blind PIN matrix state */
    bool                     setup_verified;
    bool                     seed_pages_viewed;
    cv_ui_setup_flow_t       setup_flow;
    cv_seed_verify_t         seed_verify;
    cv_pin_matrix_t          pin_matrix;
    char                     onboarding_mnemonic[CV_BIP39_MAX_MNEMONIC_LEN];
    char                     pending_pin[CV_PIN_MATRIX_MAX_DIGITS + 1U];
    size_t                   pending_pin_len;
    bool                     changing_pin;         /**< the current PIN was just given: a new one may be set */
} cv_wallet_fsm_t;

/**
 * @brief Initialize FSM into CV_STATE_BOOT_VERIFY.
 */
void cv_fsm_init(cv_wallet_fsm_t *fsm, const cv_fsm_callbacks_t *cb);

/**
 * @brief Process one event in the wallet state machine.
 */
void cv_fsm_handle_event(cv_wallet_fsm_t *fsm, const cv_fsm_event_t *evt);

/**
 * @brief Immediately zeroize all in-RAM seed and pending TX buffers and lock.
 */
void cv_fsm_lock_and_wipe_ram(cv_wallet_fsm_t *fsm);

/** Derive a key of the open wallet. The seed is decrypted only for this call. Wipe the result. */
cv_crypto_err_t cv_fsm_derive(const cv_wallet_fsm_t *fsm, cv_curve_t curve, const uint32_t *path, size_t path_len, cv_hd_key_t *out);

/** True in the normal wallet, if it was set up by firmware 1.4 or later. */
/** Give up changing the PIN. The old one stays. */
void cv_fsm_change_pin_cancel(cv_wallet_fsm_t *fsm);
bool cv_fsm_can_use_passphrase(const cv_wallet_fsm_t *fsm);

/**
 * Switch from the normal wallet to the one behind a BIP-39 passphrase, until the
 * device locks. Always wipes pass (size bytes, NUL-terminated). code identifies the
 * wallet, so that a person can tell a typing mistake from the right one.
 */
bool cv_fsm_open_passphrase(cv_wallet_fsm_t *fsm, char *pass, size_t size, uint8_t code[4], uint64_t now_ms);


/** @brief Abandon first-time setup and wipe the words and PIN from RAM. */
void cv_fsm_setup_abort(cv_wallet_fsm_t *fsm);

/**
 * @brief Returns true ONLY when the wallet has completed mandatory recovery
 *        seed setup + verification + PIN setup and is currently unlocked.
 */
bool cv_fsm_is_wallet_ready(const cv_wallet_fsm_t *fsm);

/**
 * @brief Begin interactive first-time setup in CV_STATE_ONBOARDING.
 *        Generates entropy strictly on-device; never emits plaintext seed.
 */
bool cv_fsm_setup_start(
    cv_wallet_fsm_t *fsm,
    cv_setup_mode_t mode,
    const cv_trng_hal_t *trng);

/**
 * @brief Load a recovery phrase typed on the device. Checksum must be valid.
 *        On success the FSM is ready for CV_PIN_PURPOSE_SETUP_NEW.
 */
bool cv_fsm_restore(cv_wallet_fsm_t *fsm, const char *mnemonic);

/**
 * @brief Mark all seed pages viewed on the 240x240 display and start the
 *        3-word unbiased random backup verification challenge.
 */
bool cv_fsm_setup_mark_seed_viewed(
    cv_wallet_fsm_t *fsm,
    const cv_trng_hal_t *trng);

/**
 * @brief Submit user's chosen option (0..3) for the current seed verification
 *        challenge. On mismatch, resets back to seed viewing so user retries
 *        with newly randomized positions. On 3rd pass, opens blind PIN matrix.
 */
bool cv_fsm_setup_submit_verify(
    cv_wallet_fsm_t *fsm,
    uint8_t chosen_option,
    const cv_trng_hal_t *trng,
    bool *all_passed_out);

/**
 * @brief Generate a fresh Trezor-style scrambled 0-9 blind PIN matrix on device.
 */
bool cv_fsm_pin_matrix_start(
    cv_wallet_fsm_t *fsm,
    cv_pin_purpose_t purpose,
    const cv_trng_hal_t *trng);

/**
 * @brief Submit host-tapped blind grid positions (4..8 entries, each 0..9).
 *        Maps positions through ephemeral matrix, immediately wipes matrix with
 *        cv_memzero, and handles SETUP_NEW -> SETUP_CONFIRM (with fresh scramble)
 *        -> vault provision + unlock, or LOCKED -> UNLOCK via cv_vault_unlock.
 */
cv_vault_err_t cv_fsm_pin_matrix_submit(
    cv_wallet_fsm_t *fsm,
    cv_pin_purpose_t purpose,
    const uint8_t *positions,
    size_t pos_len,
    const cv_trng_hal_t *trng,
    uint64_t now_ms,
    uint32_t *remaining_out,
    uint32_t *backoff_out);

#ifdef __cplusplus
}
#endif

#endif /* CV_WALLET_FSM_H */
