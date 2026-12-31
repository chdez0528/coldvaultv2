/**
 * @file cv_wallet_fsm.c
 * @brief ColdVault hardware wallet finite state machine implementation.
 */

#include "cv_wallet_fsm.h"

#include <stdio.h>
#include <string.h>

#include "cv_board.h"

#define CV_BASE_REVIEW_PAGES    (4U)

static void fsm_clear_pending_tx(cv_wallet_fsm_t *fsm)
{
    cv_secure_zeroize(&fsm->pending_tx, sizeof(fsm->pending_tx));
    cv_secure_zeroize(&fsm->pending_summary, sizeof(fsm->pending_summary));
    fsm->pending_adapter     = NULL;
    fsm->review_started_ms   = 0U;
    fsm->review_page         = 0U;
    fsm->review_total_pages  = 0U;
    fsm->highest_page_viewed = 0U;
    fsm->all_fields_viewed   = false;
}

static void fsm_notify_ui(const cv_wallet_fsm_t *fsm, const char *msg)
{
    if (fsm->cb != NULL && fsm->cb->ui_show_state != NULL) {
        fsm->cb->ui_show_state(fsm->state, msg);
    }
}

static void fsm_render_review(const cv_wallet_fsm_t *fsm)
{
    if (fsm->cb != NULL && fsm->cb->ui_show_clear_sign_page != NULL) {
        fsm->cb->ui_show_clear_sign_page(
            &fsm->pending_summary,
            fsm->review_page,
            fsm->review_total_pages,
            fsm->all_fields_viewed);
    }
}

/**
 * @brief Validate BIP-44/84/86 / SLIP-0010 derivation path matches the coin's
 *        SLIP-0044 coin_type to prevent cross-coin key reuse attacks.
 */
static bool fsm_validate_derivation_path(
    const cv_coin_adapter_t *adapter,
    const uint32_t *path,
    size_t path_len)
{
    if (adapter == NULL || path == NULL || path_len < 3U ||
        path_len > CV_MAX_DERIVATION_DEPTH) {
        return false;
    }

    uint32_t purpose   = path[0];
    uint32_t coin_type = path[1];
    uint32_t account   = path[2];

    /* Purpose, coin_type, and account MUST be hardened */
    if ((purpose & CV_BIP32_HARDENED) == 0U ||
        (coin_type & CV_BIP32_HARDENED) == 0U ||
        (account & CV_BIP32_HARDENED) == 0U) {
        return false;
    }

    /* Enforce SLIP-0044 coin_type match */
    if (coin_type != (adapter->slip44_coin_type | CV_BIP32_HARDENED)) {
        return false;
    }

    /* Coins that check their own change work on exactly one account */
    if (adapter->parse_keyed != NULL) {
        return path_len == 3U && purpose == (adapter->purpose | CV_BIP32_HARDENED) && account == CV_BIP32_HARDENED;
    }

    /* Cardano signs from its own account (CIP-1852) */
    if (adapter->curve == CV_CURVE_CARDANO) {
        return path_len == 3U && purpose == (adapter->purpose | CV_BIP32_HARDENED) && account == CV_BIP32_HARDENED;
    }

    /* Allow only standard BIP-44/49/84/86 purposes */
    uint32_t raw_purpose = purpose & ~CV_BIP32_HARDENED;
    if (raw_purpose != 44U && raw_purpose != 49U &&
        raw_purpose != 84U && raw_purpose != 86U) {
        return false;
    }

    /* Ed25519 (SLIP-0010) requires ALL path components to be hardened */
    if (adapter->curve == CV_CURVE_ED25519) {
        for (size_t i = 0U; i < path_len; i++) {
            if ((path[i] & CV_BIP32_HARDENED) == 0U) {
                return false;
            }
        }
    }

    return true;
}

void cv_fsm_init(cv_wallet_fsm_t *fsm, const cv_fsm_callbacks_t *cb)
{
    if (fsm == NULL) {
        return;
    }
    memset(fsm, 0, sizeof(*fsm));
    fsm->state = CV_STATE_BOOT_VERIFY;
    fsm->cb    = cb;
    fsm_notify_ui(fsm, "Verifying Secure Boot & SEs...");
}

void cv_fsm_lock_and_wipe_ram(cv_wallet_fsm_t *fsm)
{
    if (fsm == NULL) {
        return;
    }
    cv_secure_zeroize(fsm->session_seed, sizeof(fsm->session_seed));
    fsm->seed_loaded = false;
    fsm_clear_pending_tx(fsm);
    cv_pin_matrix_zeroize(&fsm->pin_matrix);
    cv_seed_verify_zeroize(&fsm->seed_verify);
    cv_memzero(fsm->onboarding_mnemonic, sizeof(fsm->onboarding_mnemonic));
    cv_memzero(fsm->pending_pin, sizeof(fsm->pending_pin));
    fsm->pending_pin_len = 0U;

    /* Never allow LOCK_NOW to escape BOOT_VERIFY (fail-closed boot halt), WIPED, or ONBOARDING */
    if (fsm->state != CV_STATE_BOOT_VERIFY &&
        fsm->state != CV_STATE_WIPED &&
        fsm->state != CV_STATE_ONBOARDING) {
        fsm->state = CV_STATE_LOCKED;
        fsm_notify_ui(fsm, "Locked - Enter PIN");
    }
}

static void fsm_execute_signing(cv_wallet_fsm_t *fsm, uint64_t now_ms, uint32_t hold_duration_ms)
{
    /* Hardened fault-injection double-check on all signing preconditions */
    volatile uint32_t ok_1 =
        (fsm->seed_loaded &&
         fsm->pending_adapter != NULL &&
         fsm->all_fields_viewed &&
         hold_duration_ms >= CV_BTN_CONFIRM_HOLD_MS &&
         (fsm->pending_summary.warning_flags & CV_WARN_BLIND_SIGN_BLOCKED) == 0U)
            ? CV_FI_TRUE
            : CV_FI_FALSE;
    cv_fi_barrier();
    volatile uint32_t ok_2 =
        (fsm->seed_loaded &&
         fsm->pending_adapter != NULL &&
         fsm->all_fields_viewed &&
         hold_duration_ms >= CV_BTN_CONFIRM_HOLD_MS &&
         (fsm->pending_summary.warning_flags & CV_WARN_BLIND_SIGN_BLOCKED) == 0U)
            ? CV_FI_TRUE
            : CV_FI_FALSE;

    if (ok_1 != CV_FI_TRUE || ok_2 != CV_FI_TRUE) {
        fsm_clear_pending_tx(fsm);
        fsm->state = CV_STATE_IDLE;
        if (fsm->cb != NULL && fsm->cb->host_send_error != NULL) {
            fsm->cb->host_send_error(-1, "Signing precondition failed");
        }
        fsm_notify_ui(fsm, "Ready");
        return;
    }

    fsm->state = CV_STATE_SIGNING;
    fsm_notify_ui(fsm, "Signing...");

    cv_hd_key_t ephemeral_key;
    uint8_t signature[CV_MAX_SIG_LEN];
    size_t sig_len = sizeof(signature);

    cv_crypto_err_t derr = cv_hd_derive_path(
        fsm->session_seed,
        fsm->pending_adapter->curve,
        fsm->pending_tx.path,
        fsm->pending_tx.path_len,
        &ephemeral_key);

    if (derr != CV_CRYPTO_OK) {
        cv_hd_key_zeroize(&ephemeral_key);
        if (fsm->cb != NULL && fsm->cb->host_send_error != NULL) {
            fsm->cb->host_send_error((int)derr, "Key derivation failed");
        }
        goto done;
    }

    cv_coin_err_t serr = fsm->pending_adapter->sign_tx(
        &ephemeral_key,
        fsm->pending_tx.raw_tx,
        fsm->pending_tx.raw_tx_len,
        signature,
        &sig_len);

    /* SECURITY INVARIANT: Wipe ephemeral private key IMMEDIATELY after signing */
    cv_hd_key_zeroize(&ephemeral_key);

    if (serr == CV_COIN_OK) {
        if (fsm->cb != NULL && fsm->cb->host_send_signature != NULL) {
            fsm->cb->host_send_signature(fsm->pending_tx.coin_id, signature, sig_len);
        }
    } else {
        if (fsm->cb != NULL && fsm->cb->host_send_error != NULL) {
            fsm->cb->host_send_error((int)serr, "Transaction signing failed");
        }
    }

done:
    cv_secure_zeroize(signature, sizeof(signature));
    fsm_clear_pending_tx(fsm);
    fsm->last_activity_ms = now_ms;
    fsm->state = CV_STATE_IDLE;
    fsm_notify_ui(fsm, "Ready");
}

void cv_fsm_handle_event(cv_wallet_fsm_t *fsm, const cv_fsm_event_t *evt)
{
    if (fsm == NULL || evt == NULL) {
        return;
    }

    /* Global lock request */
    if (evt->type == CV_EVT_LOCK_NOW) {
        cv_fsm_lock_and_wipe_ram(fsm);
        return;
    }

    /* Periodic timeout checks (guarded against non-monotonic timestamps) */
    if (evt->type == CV_EVT_TICK) {
        if (fsm->state == CV_STATE_IDLE &&
            evt->now_ms >= fsm->last_activity_ms &&
            (evt->now_ms - fsm->last_activity_ms) >= CV_IDLE_LOCK_TIMEOUT_MS) {
            cv_fsm_lock_and_wipe_ram(fsm);
            return;
        }
        if (fsm->state == CV_STATE_REVIEW_TX &&
            evt->now_ms >= fsm->review_started_ms &&
            (evt->now_ms - fsm->review_started_ms) >= CV_REVIEW_TIMEOUT_MS) {
            fsm_clear_pending_tx(fsm);
            fsm->state = CV_STATE_IDLE;
            fsm->last_activity_ms = evt->now_ms;
            if (fsm->cb != NULL && fsm->cb->host_send_error != NULL) {
                fsm->cb->host_send_error(-2, "Review timeout - TX cancelled");
            }
            fsm_notify_ui(fsm, "TX Cancelled (Timeout)");
            return;
        }
        return;
    }

    switch (fsm->state) {
        case CV_STATE_BOOT_VERIFY:
            if (evt->type == CV_EVT_BOOT_OK) {
                if (cv_vault_is_provisioned()) {
                    fsm->state = CV_STATE_LOCKED;
                    fsm_notify_ui(fsm, "Locked - Enter PIN");
                } else {
                    fsm->state = CV_STATE_ONBOARDING;
                    fsm_notify_ui(fsm, "Setup: Generate or Restore Seed");
                }
            } else if (evt->type == CV_EVT_BOOT_FAIL) {
                /* Fail closed: remain halted in BOOT_VERIFY */
                fsm_notify_ui(fsm, "HALT: Integrity / SE Check Failed");
            }
            break;

        case CV_STATE_ONBOARDING:
            if (evt->type == CV_EVT_PROVISION_COMPLETE) {
                fsm->state = CV_STATE_LOCKED;
                fsm_notify_ui(fsm, "Seed Saved - Enter PIN to Unlock");
            } else if (evt->type == CV_EVT_HOST_TX_REQUEST) {
                if (fsm->cb != NULL && fsm->cb->host_send_error != NULL) {
                    fsm->cb->host_send_error(-5, "Device uninitialized: complete seed & PIN setup first");
                }
            }
            break;

        case CV_STATE_LOCKED:
            if (evt->type == CV_EVT_PIN_SUBMIT && evt->data.pin_input.pin != NULL) {
                uint32_t remaining = 0U;
                uint32_t backoff_ms = 0U;
                cv_vault_err_t verr = cv_vault_unlock(
                    evt->data.pin_input.pin,
                    evt->data.pin_input.pin_len,
                    fsm->session_seed,
                    &remaining,
                    &backoff_ms);

                if (verr == CV_VAULT_OK) {
                    fsm->seed_loaded = true;
                    fsm->last_activity_ms = evt->now_ms;
                    fsm->state = CV_STATE_IDLE;
                    fsm_notify_ui(fsm, "Unlocked - Ready");
                } else if (verr == CV_VAULT_ERR_WIPED) {
                    cv_secure_zeroize(fsm->session_seed, sizeof(fsm->session_seed));
                    fsm->seed_loaded = false;
                    fsm->state = CV_STATE_WIPED;
                    fsm_notify_ui(fsm, "WIPED after 8 failed PINs");
                } else if (verr == CV_VAULT_ERR_BACKOFF_ACTIVE) {
                    char msg[64];
                    snprintf(msg, sizeof(msg), "Wait %lus before retry",
                             (unsigned long)((backoff_ms + 999U) / 1000U));
                    fsm_notify_ui(fsm, msg);
                } else {
                    char msg[64];
                    snprintf(msg, sizeof(msg), "Wrong PIN (%lu left, wait %lus)",
                             (unsigned long)remaining,
                             (unsigned long)(backoff_ms / 1000U));
                    fsm_notify_ui(fsm, msg);
                }
            }
            break;

        case CV_STATE_IDLE:
            if (evt->type == CV_EVT_HOST_TX_REQUEST && evt->data.tx_req != NULL) {
                const cv_tx_request_t *req = evt->data.tx_req;
                const cv_coin_adapter_t *adapter = cv_coin_find_by_id(req->coin_id);

                if (adapter == NULL || req->raw_tx_len == 0U ||
                    req->raw_tx_len > CV_FSM_MAX_TX_BYTES ||
                    !fsm_validate_derivation_path(adapter, req->path, req->path_len)) {
                    if (fsm->cb != NULL && fsm->cb->host_send_error != NULL) {
                        fsm->cb->host_send_error(-3, "Unsupported coin or invalid TX/path");
                    }
                    break;
                }

                cv_clear_sign_summary_t summary;
                cv_coin_err_t perr = CV_COIN_ERR_SIGN_FAIL;
                memset(&summary, 0, sizeof(summary));
                if (adapter->parse_keyed != NULL) {
                    cv_hd_key_t account;
                    if (cv_hd_derive_path(fsm->session_seed, adapter->curve, req->path, req->path_len, &account) == CV_CRYPTO_OK) {
                        perr = adapter->parse_keyed(&account, req->raw_tx, req->raw_tx_len, &summary);
                    }
                    cv_hd_key_zeroize(&account);
                } else {
                    perr = adapter->parse_tx(req->raw_tx, req->raw_tx_len, &summary);
                }
                if (perr != CV_COIN_OK || (summary.warning_flags & CV_WARN_BLIND_SIGN_BLOCKED) != 0U) {
                    cv_secure_zeroize(&summary, sizeof(summary));
                    if (fsm->cb != NULL && fsm->cb->host_send_error != NULL) {
                        fsm->cb->host_send_error((int)perr, "Clear-signing failed: blind sign refused");
                    }
                    fsm_notify_ui(fsm, "Blocked: Unparseable TX");
                    break;
                }

                fsm->pending_tx          = *req;
                fsm->pending_summary     = summary;
                cv_secure_zeroize(&summary, sizeof(summary));
                fsm->pending_adapter     = adapter;
                fsm->review_started_ms   = evt->now_ms;
                fsm->last_activity_ms    = evt->now_ms;
                fsm->review_page         = 0U;
                fsm->review_total_pages  = (uint8_t)(CV_BASE_REVIEW_PAGES + fsm->pending_summary.extra_line_count);
                fsm->highest_page_viewed = 0U;
                fsm->all_fields_viewed   = false;
                fsm->state               = CV_STATE_REVIEW_TX;

                fsm_render_review(fsm);
            }
            break;

        case CV_STATE_REVIEW_TX:
            fsm->last_activity_ms = evt->now_ms;
            if (evt->type == CV_EVT_BTN_DOWN) {
                if (fsm->review_page + 1U < fsm->review_total_pages) {
                    fsm->review_page++;
                    if (fsm->review_page > fsm->highest_page_viewed) {
                        fsm->highest_page_viewed = fsm->review_page;
                    }
                    if (fsm->highest_page_viewed + 1U >= fsm->review_total_pages) {
                        fsm->all_fields_viewed = true;
                    }
                }
                fsm_render_review(fsm);
            } else if (evt->type == CV_EVT_BTN_UP) {
                if (fsm->review_page > 0U) {
                    fsm->review_page--;
                }
                fsm_render_review(fsm);
            } else if (evt->type == CV_EVT_BTN_CANCEL) {
                fsm_clear_pending_tx(fsm);
                fsm->state = CV_STATE_IDLE;
                if (fsm->cb != NULL && fsm->cb->host_send_error != NULL) {
                    fsm->cb->host_send_error(-4, "User rejected transaction");
                }
                fsm_notify_ui(fsm, "TX Rejected");
            } else if (evt->type == CV_EVT_BTN_CONFIRM_HOLD) {
                /* Fault-injection hardened double-check before entering SIGNING */
                volatile uint32_t confirm_1 =
                    (fsm->all_fields_viewed &&
                     evt->data.hold_duration_ms >= CV_BTN_CONFIRM_HOLD_MS)
                        ? CV_FI_TRUE
                        : CV_FI_FALSE;
                cv_fi_barrier();
                volatile uint32_t confirm_2 =
                    (fsm->all_fields_viewed &&
                     evt->data.hold_duration_ms >= CV_BTN_CONFIRM_HOLD_MS)
                        ? CV_FI_TRUE
                        : CV_FI_FALSE;

                if (confirm_1 == CV_FI_TRUE && confirm_2 == CV_FI_TRUE) {
                    fsm_execute_signing(fsm, evt->now_ms, evt->data.hold_duration_ms);
                } else {
                    fsm_notify_ui(fsm, "Scroll all fields first!");
                    fsm_render_review(fsm);
                }
            }
            break;

        case CV_STATE_SIGNING:
            /* Non-reentrant: ignore events while signing completes */
            break;

        case CV_STATE_WIPED:
            if (evt->type == CV_EVT_BTN_CONFIRM_HOLD &&
                evt->data.hold_duration_ms >= CV_BTN_CONFIRM_HOLD_MS) {
                fsm->state = CV_STATE_ONBOARDING;
                fsm_notify_ui(fsm, "Setup: Generate or Restore Seed");
            }
            break;
    }
}

/* =========================================================================
 * Mandatory Interactive First-Time Setup & Blind PIN Matrix Handlers
 * ========================================================================= */
static void fsm_wipe_onboarding_secrets(cv_wallet_fsm_t *fsm)
{
    cv_memzero(fsm->onboarding_mnemonic, sizeof(fsm->onboarding_mnemonic));
    cv_memzero(fsm->pending_pin, sizeof(fsm->pending_pin));
    fsm->pending_pin_len = 0U;
    cv_seed_verify_zeroize(&fsm->seed_verify);
    cv_pin_matrix_zeroize(&fsm->pin_matrix);
}

void cv_fsm_setup_abort(cv_wallet_fsm_t *fsm)
{
    if (fsm != NULL && fsm->state == CV_STATE_ONBOARDING) {
        fsm_wipe_onboarding_secrets(fsm);
        fsm->setup_verified    = false;
        fsm->seed_pages_viewed = false;
    }
}

bool cv_fsm_is_wallet_ready(const cv_wallet_fsm_t *fsm)
{
    if (fsm == NULL) {
        return false;
    }
    return (fsm->state == CV_STATE_IDLE &&
            fsm->seed_loaded &&
            cv_vault_is_provisioned());
}

bool cv_fsm_setup_start(
    cv_wallet_fsm_t *fsm,
    cv_setup_mode_t mode,
    const cv_trng_hal_t *trng)
{
    if (fsm == NULL || fsm->state != CV_STATE_ONBOARDING) {
        return false;
    }
    /*
     * Shamir and Restore used to fall through to "generate a new 12-word seed":
     * the user believed they had shares, or had restored a wallet, and had not.
     * Refuse until share display and word entry exist.
     */
    if (mode != CV_SETUP_MODE_BIP39_12 && mode != CV_SETUP_MODE_BIP39_24) {
        fsm_notify_ui(fsm, "Not supported yet");
        return false;
    }
    fsm_wipe_onboarding_secrets(fsm);
    fsm->setup_verified    = false;
    fsm->seed_pages_viewed = false;

    size_t ent_len = (mode == CV_SETUP_MODE_BIP39_24)
                         ? CV_ENTROPY_256_BYTES
                         : CV_ENTROPY_128_BYTES;
    uint8_t entropy[CV_ENTROPY_256_BYTES];
    if (cv_generate_conditioned_entropy(trng, NULL, 0U, entropy, ent_len) != CV_CRYPTO_OK) {
        cv_memzero(entropy, sizeof(entropy));
        return false;
    }

    cv_crypto_err_t cerr = cv_bip39_generate_mnemonic(
        entropy, ent_len,
        fsm->onboarding_mnemonic, sizeof(fsm->onboarding_mnemonic));
    cv_memzero(entropy, sizeof(entropy));
    if (cerr != CV_CRYPTO_OK) {
        fsm_wipe_onboarding_secrets(fsm);
        return false;
    }

    cv_ui_setup_init(&fsm->setup_flow);
    cv_ui_setup_select_mode(&fsm->setup_flow, mode);
    fsm_notify_ui(fsm, "Setup: Write Down Recovery Seed");
    return true;
}

bool cv_fsm_restore(cv_wallet_fsm_t *fsm, const char *mnemonic)
{
    if (fsm == NULL || mnemonic == NULL || fsm->state != CV_STATE_ONBOARDING ||
        strlen(mnemonic) >= sizeof(fsm->onboarding_mnemonic) ||
        cv_bip39_validate_mnemonic(mnemonic) != CV_CRYPTO_OK) {
        return false;
    }
    fsm_wipe_onboarding_secrets(fsm);
    memcpy(fsm->onboarding_mnemonic, mnemonic, strlen(mnemonic) + 1U);
    fsm->setup_verified = true;
    fsm->setup_flow.step = CV_SETUP_STEP_SET_PIN;
    return true;
}

bool cv_fsm_setup_mark_seed_viewed(
    cv_wallet_fsm_t *fsm,
    const cv_trng_hal_t *trng)
{
    if (fsm == NULL || fsm->state != CV_STATE_ONBOARDING ||
        fsm->onboarding_mnemonic[0] == '\0') {
        return false;
    }
    fsm->seed_pages_viewed = true;
    if (!cv_seed_verify_init(&fsm->seed_verify, fsm->onboarding_mnemonic, trng)) {
        return false;
    }
    fsm->setup_flow.step = CV_SETUP_STEP_VERIFY_WORDS;
    fsm_notify_ui(fsm, "Setup: Verify Recovery Seed Words");
    return true;
}

bool cv_fsm_setup_submit_verify(
    cv_wallet_fsm_t *fsm,
    uint8_t chosen_option,
    const cv_trng_hal_t *trng,
    bool *all_passed_out)
{
    if (all_passed_out != NULL) {
        *all_passed_out = false;
    }
    if (fsm == NULL || fsm->state != CV_STATE_ONBOARDING ||
        !fsm->seed_pages_viewed || !fsm->seed_verify.active) {
        return false;
    }

    bool all_passed = false;
    bool ok = cv_seed_verify_submit(
        &fsm->seed_verify,
        fsm->onboarding_mnemonic,
        chosen_option,
        trng,
        &all_passed);

    if (!ok) {
        /* Wrong answer: send user back to re-view seed; fresh positions on retry */
        fsm->seed_pages_viewed = false;
        fsm->setup_verified    = false;
        fsm->setup_flow.step   = CV_SETUP_STEP_SHOW_WORDS;
        fsm_notify_ui(fsm, "Wrong Word - Re-View Seed & Retry");
        return false;
    }

    if (all_passed) {
        fsm->setup_verified  = true;
        fsm->setup_flow.step = CV_SETUP_STEP_SET_PIN;
        (void)cv_pin_matrix_generate(&fsm->pin_matrix, CV_PIN_PURPOSE_SETUP_NEW, trng);
        fsm_notify_ui(fsm, "Seed Verified - Set 4-50 Digit PIN");
        if (all_passed_out != NULL) {
            *all_passed_out = true;
        }
    }
    return true;
}

bool cv_fsm_pin_matrix_start(
    cv_wallet_fsm_t *fsm,
    cv_pin_purpose_t purpose,
    const cv_trng_hal_t *trng)
{
    if (fsm == NULL) {
        return false;
    }
    if (purpose == CV_PIN_PURPOSE_UNLOCK) {
        if (fsm->state != CV_STATE_LOCKED) {
            return false;
        }
    } else if (purpose == CV_PIN_PURPOSE_SETUP_NEW || purpose == CV_PIN_PURPOSE_SETUP_CONFIRM) {
        if (fsm->state != CV_STATE_ONBOARDING || !fsm->setup_verified) {
            return false;
        }
    } else {
        return false;
    }
    return cv_pin_matrix_generate(&fsm->pin_matrix, purpose, trng);
}

cv_vault_err_t cv_fsm_pin_matrix_submit(
    cv_wallet_fsm_t *fsm,
    cv_pin_purpose_t purpose,
    const uint8_t *positions,
    size_t pos_len,
    const cv_trng_hal_t *trng,
    uint64_t now_ms,
    uint32_t *remaining_out,
    uint32_t *backoff_out)
{
    if (fsm == NULL || positions == NULL) {
        return CV_VAULT_ERR_INVALID_ARG;
    }
    if (!fsm->pin_matrix.active || fsm->pin_matrix.purpose != purpose) {
        cv_pin_matrix_zeroize(&fsm->pin_matrix);
        return CV_VAULT_ERR_INVALID_ARG;
    }

    char decoded_pin[CV_PIN_MATRIX_MAX_DIGITS + 1U];
    memset(decoded_pin, 0, sizeof(decoded_pin));
    if (!cv_pin_matrix_decode(&fsm->pin_matrix, positions, pos_len,
                              decoded_pin, sizeof(decoded_pin))) {
        cv_memzero(decoded_pin, sizeof(decoded_pin));
        return CV_VAULT_ERR_INVALID_ARG;
    }

    cv_vault_err_t ret = CV_VAULT_ERR_INVALID_ARG;

    if (purpose == CV_PIN_PURPOSE_SETUP_NEW) {
        if (fsm->state != CV_STATE_ONBOARDING || !fsm->setup_verified) {
            ret = CV_VAULT_ERR_NOT_PROVISIONED;
        } else {
            cv_memzero(fsm->pending_pin, sizeof(fsm->pending_pin));
            memcpy(fsm->pending_pin, decoded_pin, pos_len);
            fsm->pending_pin[pos_len] = '\0';
            fsm->pending_pin_len = pos_len;
            /* Generate a BRAND-NEW random scramble for PIN confirmation */
            if (cv_pin_matrix_generate(&fsm->pin_matrix, CV_PIN_PURPOSE_SETUP_CONFIRM, trng)) {
                fsm_notify_ui(fsm, "Confirm New PIN (Rescrambled)");
                ret = CV_VAULT_OK;
            } else {
                cv_memzero(fsm->pending_pin, sizeof(fsm->pending_pin));
                fsm->pending_pin_len = 0U;
                ret = CV_VAULT_ERR_CRYPTO_FAIL;
            }
        }
    } else if (purpose == CV_PIN_PURPOSE_SETUP_CONFIRM) {
        if (fsm->state != CV_STATE_ONBOARDING || !fsm->setup_verified ||
            fsm->pending_pin_len < CV_PIN_MATRIX_MIN_DIGITS) {
            ret = CV_VAULT_ERR_INVALID_ARG;
        } else if (pos_len != fsm->pending_pin_len ||
                   cv_ct_memcmp((const uint8_t *)decoded_pin,
                                (const uint8_t *)fsm->pending_pin,
                                pos_len) != 0) {
            /* PINs did not match: wipe pending PIN and re-scramble for SETUP_NEW */
            cv_memzero(fsm->pending_pin, sizeof(fsm->pending_pin));
            fsm->pending_pin_len = 0U;
            (void)cv_pin_matrix_generate(&fsm->pin_matrix, CV_PIN_PURPOSE_SETUP_NEW, trng);
            fsm_notify_ui(fsm, "PIN Mismatch - Try Again");
            ret = CV_VAULT_ERR_WRONG_PIN;
        } else {
            uint8_t master_seed[CV_BIP39_SEED_LEN];
            if (cv_bip39_mnemonic_to_seed(fsm->onboarding_mnemonic, "", master_seed) != CV_CRYPTO_OK) {
                cv_memzero(master_seed, sizeof(master_seed));
                ret = CV_VAULT_ERR_CRYPTO_FAIL;
            } else {
                ret = cv_vault_provision(decoded_pin, pos_len, master_seed);
                if (ret == CV_VAULT_OK) {
                    memcpy(fsm->session_seed, master_seed, CV_BIP39_SEED_LEN);
                    fsm->seed_loaded      = true;
                    fsm->last_activity_ms = now_ms;
                    fsm->setup_flow.pin_set = true;
                    fsm->setup_flow.step  = CV_SETUP_STEP_COMPLETE;
                    fsm->state            = CV_STATE_IDLE;
                    fsm_wipe_onboarding_secrets(fsm);
                    fsm_notify_ui(fsm, "Setup Complete - Wallet Ready");
                }
                cv_memzero(master_seed, sizeof(master_seed));
            }
        }
    } else if (purpose == CV_PIN_PURPOSE_UNLOCK) {
        if (fsm->state != CV_STATE_LOCKED) {
            ret = CV_VAULT_ERR_INVALID_ARG;
        } else {
            uint32_t rem = 0U;
            uint32_t backoff = 0U;
            ret = cv_vault_unlock(decoded_pin, pos_len, fsm->session_seed, &rem, &backoff);
            if (remaining_out != NULL) {
                *remaining_out = rem;
            }
            if (backoff_out != NULL) {
                *backoff_out = backoff;
            }
            if (ret == CV_VAULT_OK) {
                fsm->seed_loaded      = true;
                fsm->last_activity_ms = now_ms;
                fsm->state            = CV_STATE_IDLE;
                fsm_notify_ui(fsm, "Unlocked - Ready");
            } else if (ret == CV_VAULT_ERR_WIPED) {
                cv_secure_zeroize(fsm->session_seed, sizeof(fsm->session_seed));
                fsm->seed_loaded = false;
                fsm->state       = CV_STATE_WIPED;
                fsm_notify_ui(fsm, "WIPED after 8 failed PINs");
            }
        }
    }

    cv_memzero(decoded_pin, sizeof(decoded_pin));
    return ret;
}
