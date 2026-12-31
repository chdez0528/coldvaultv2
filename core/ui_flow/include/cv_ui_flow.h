/**
 * @file cv_ui_flow.h
 * @brief Trezor-style simple, one-detail-per-screen UX flow tailored to
 *        PCB_ColdVault's 1.3" 240x240 ST7789 SPI2 display and 3 tactile buttons:
 *          SW1 (PH3) = UP / BACK
 *          SW2 (PB4) = DOWN / NEXT
 *          SW3 (PB5) = CONFIRM / HOLD-TO-SIGN (1500 ms)
 */

#ifndef CV_UI_FLOW_H
#define CV_UI_FLOW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cv_coin_registry.h"
#include "cv_entropy_bip39.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CV_UI_MAX_SCREENS           (10U)
#define CV_UI_TITLE_MAX             (32U)
#define CV_UI_BODY_MAX              (128U)
#define CV_UI_FOOTER_MAX            (48U)

typedef enum {
    CV_UI_STYLE_NORMAL = 0,       /**< Dark navy / crisp white text on ST7789 */
    CV_UI_STYLE_WARN   = 1,       /**< Bold amber warning banner (HIGH_FEE) */
    CV_UI_STYLE_DANGER = 2,       /**< Bold red danger banner (UNLIMITED_APPROVAL / BLIND_SIGN) */
    CV_UI_STYLE_CONFIRM = 3       /**< Green hold-to-sign confirmation screen */
} cv_ui_style_t;

typedef enum {
    CV_UI_BTN_UP = 0,             /**< SW1 (PH3) */
    CV_UI_BTN_DOWN,               /**< SW2 (PB4) */
    CV_UI_BTN_CONFIRM_SHORT,      /**< SW3 (PB5) short press */
    CV_UI_BTN_CONFIRM_HOLD        /**< SW3 (PB5) held >= 1500 ms */
} cv_ui_button_t;

/**
 * @brief Single 240x240 ST7789 screen model (one detail per screen).
 */
typedef struct {
    cv_ui_style_t style;
    char          title[CV_UI_TITLE_MAX];
    char          body[CV_UI_BODY_MAX];
    char          footer[CV_UI_FOOTER_MAX];
    uint8_t       screen_idx;
    uint8_t       total_screens;
    bool          is_sign_confirm;
    bool          is_blocked;
} cv_ui_screen_t;

/* =========================================================================
 * 1. Transaction Clear-Signing Flow (One Detail Per Screen)
 * ========================================================================= */
typedef struct {
    cv_ui_screen_t screens[CV_UI_MAX_SCREENS];
    uint8_t        screen_count;
    uint8_t        current_idx;
    uint8_t        highest_viewed;
    bool           all_viewed;
    bool           blind_sign_blocked;
} cv_ui_tx_flow_t;

/**
 * @brief Build a Trezor-style one-detail-per-screen clear-signing sequence:
 *          [Optional Bold Warning Screen(s)] ->
 *          Screen 1: Recipient ->
 *          Screen 2: Amount ->
 *          Screen 3: Network Fee ->
 *          [Optional Extra Line Screen(s), e.g. Token Contract] ->
 *          Final Screen: Hold SW3 (1.5s) to Sign (omitted if BLIND_SIGN_BLOCKED).
 */
bool cv_ui_tx_flow_build(cv_ui_tx_flow_t *flow, const cv_clear_sign_summary_t *summary);

/**
 * @brief Handle SW1/SW2/SW3 button press during clear-signing review.
 *        Returns true ONLY when the user has viewed every screen, the TX is
 *        NOT blind-sign blocked, and SW3 is held >= 1500 ms on the final screen.
 */
bool cv_ui_tx_flow_on_button(cv_ui_tx_flow_t *flow, cv_ui_button_t btn, uint32_t hold_ms);

/** Return the currently active 240x240 screen model. */
const cv_ui_screen_t *cv_ui_tx_flow_current(const cv_ui_tx_flow_t *flow);

/* =========================================================================
 * 2. Simple Setup, Shamir Backup & Passphrase Recovery Flow
 * ========================================================================= */
typedef enum {
    CV_SETUP_MODE_BIP39_12 = 0,   /**< Standard 12-word BIP-39 */
    CV_SETUP_MODE_BIP39_24,       /**< Standard 24-word BIP-39 */
    CV_SETUP_MODE_SLIP39_2OF3,    /**< Shamir SLIP-39 2-of-3 backup */
    CV_SETUP_MODE_SLIP39_3OF5,    /**< Shamir SLIP-39 3-of-5 backup */
    CV_SETUP_MODE_RESTORE         /**< Restore existing BIP-39 or SLIP-39 */
} cv_setup_mode_t;

typedef enum {
    CV_SETUP_STEP_CHOOSE_MODE = 0,
    CV_SETUP_STEP_SHOW_WORDS,
    CV_SETUP_STEP_VERIFY_WORDS,
    CV_SETUP_STEP_SET_PIN,
    CV_SETUP_STEP_PASSPHRASE_TOGGLE,
    CV_SETUP_STEP_COMPLETE
} cv_setup_step_t;

typedef struct {
    cv_setup_step_t step;
    cv_setup_mode_t mode;
    uint8_t         total_shares;
    uint8_t         threshold;
    uint8_t         current_share;
    uint8_t         total_words;
    uint8_t         current_word_idx;
    uint8_t         verify_passed_count;
    bool            pin_set;
    bool            passphrase_enabled;
} cv_ui_setup_flow_t;

/** Initialize the Trezor-style onboarding/recovery flow. */
void cv_ui_setup_init(cv_ui_setup_flow_t *setup);

/** Select backup mode (BIP-39 12/24w, SLIP-39 2-of-3 / 3-of-5, or Restore). */
void cv_ui_setup_select_mode(cv_ui_setup_flow_t *setup, cv_setup_mode_t mode);

/** Advance setup state on SW1/SW2/SW3 input. */
void cv_ui_setup_on_button(cv_ui_setup_flow_t *setup, cv_ui_button_t btn);

/** Record successful word verification check (requires 3 verified words). */
void cv_ui_setup_mark_word_verified(cv_ui_setup_flow_t *setup);

/** Record PIN confirmation and advance to Passphrase toggle. */
void cv_ui_setup_mark_pin_set(cv_ui_setup_flow_t *setup);

/** Render current setup step into a 240x240 screen model. */
void cv_ui_setup_render(const cv_ui_setup_flow_t *setup, const char *active_word,
                        cv_ui_screen_t *out_screen);


/* =========================================================================
 * 3. Interactive Seed Backup Verification (Device-Only Candidate Words)
 * ========================================================================= */
#define CV_SEED_VERIFY_ROUNDS       (3U)
#define CV_SEED_VERIFY_OPTIONS      (4U)
#define CV_SEED_MAX_WORDS           (33U)
#define CV_SEED_WORD_MAX_LEN        (16U)

typedef struct {
    uint8_t total_words;
    uint8_t round_idx;
    uint8_t challenge_positions[CV_SEED_VERIFY_ROUNDS]; /**< 0-based word indices */
    char    options[CV_SEED_VERIFY_OPTIONS][CV_SEED_WORD_MAX_LEN];
    uint8_t correct_option_idx;
    bool    active;
    bool    verified;
} cv_seed_verify_t;

/**
 * @brief Start interactive seed verification: select 3 distinct random word
 *        positions via unbiased CSPRNG and prepare round 0's 4 shuffled options
 *        (1 correct + 3 distinct BIP-39 decoys) for device-only display.
 */
bool cv_seed_verify_init(
    cv_seed_verify_t *v,
    const char *mnemonic,
    const cv_trng_hal_t *trng);

/**
 * @brief Return the 1-based word position for the current verification round
 *        (safe to transmit to host; candidate words stay strictly on-device).
 */
uint8_t cv_seed_verify_current_position_1based(const cv_seed_verify_t *v);

/**
 * @brief Submit user's chosen option index (0..3). On wrong answer, wipes and
 *        deactivates challenge so user re-views seed and retries with fresh
 *        random positions. On 3rd correct answer, sets verified=true and wipes
 *        temporary option buffers.
 */
bool cv_seed_verify_submit(
    cv_seed_verify_t *v,
    const char *mnemonic,
    uint8_t chosen_option,
    const cv_trng_hal_t *trng,
    bool *all_passed_out);

/** Render current seed verification challenge (options 1..4) onto 240x240 ST7789. */
void cv_seed_verify_render(const cv_seed_verify_t *v, cv_ui_screen_t *out_screen);

/** Securely zeroize all seed verification state in RAM. */
void cv_seed_verify_zeroize(cv_seed_verify_t *v);

/* =========================================================================
 * 4. Trezor-Style Scrambled 0-9 Blind PIN Matrix (8-50 digits)
 * ========================================================================= */
#define CV_PIN_MATRIX_KEYS          (10U) /* 3x3 grid (0..8) + centered bottom key (9) */
#define CV_PIN_MATRIX_MIN_DIGITS    (8U)    /* as CV_PIN_MIN_LEN */
#define CV_PIN_MATRIX_MAX_DIGITS    (50U)

typedef enum {
    CV_PIN_PURPOSE_UNLOCK        = 0,
    CV_PIN_PURPOSE_SETUP_NEW     = 1,
    CV_PIN_PURPOSE_SETUP_CONFIRM = 2,
    CV_PIN_PURPOSE_CHANGE_VERIFY = 3     /**< the current PIN, before a new one is chosen */
} cv_pin_purpose_t;

typedef struct {
    uint8_t          digits[CV_PIN_MATRIX_KEYS]; /**< Permutation of 0..9 (device-only!) */
    cv_pin_purpose_t purpose;
    bool             active;
} cv_pin_matrix_t;

/**
 * @brief Generate a cryptographically unbiased Fisher-Yates permutation of 0..9
 *        for display ONLY on ColdVault's 240x240 ST7789 screen.
 */
bool cv_pin_matrix_generate(
    cv_pin_matrix_t *m,
    cv_pin_purpose_t purpose,
    const cv_trng_hal_t *trng);

/**
 * @brief Decode host-submitted blind grid positions (8..50 entries, each 0..9)
 *        through m->digits into ASCII PIN digits in pin_out, and IMMEDIATELY
 *        zeroize m with cv_memzero (even on invalid input).
 */
bool cv_pin_matrix_decode(
    cv_pin_matrix_t *m,
    const uint8_t *positions,
    size_t pos_len,
    char *pin_out,
    size_t pin_out_max);

/** Render the 3x3+1 scrambled 0-9 keypad onto the 240x240 ST7789 screen model. */
void cv_pin_matrix_render(const cv_pin_matrix_t *m, cv_ui_screen_t *out_screen);

/** Securely zeroize an ephemeral PIN matrix. */
void cv_pin_matrix_zeroize(cv_pin_matrix_t *m);

#ifdef __cplusplus
}
#endif

#endif /* CV_UI_FLOW_H */
