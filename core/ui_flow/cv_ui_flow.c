/**
 * @file cv_ui_flow.c
 * @brief Trezor-style simple 240x240 ST7789 UX flow for PCB_ColdVault.
 */

#include "cv_ui_flow.h"

#include <stdio.h>
#include <string.h>

#include "cv_board.h"
#include "cv_entropy_bip39.h"

static void append_screen(
    cv_ui_tx_flow_t *flow,
    cv_ui_style_t style,
    const char *title,
    const char *body,
    const char *footer,
    bool is_sign_confirm,
    bool is_blocked)
{
    if (flow->screen_count >= CV_UI_MAX_SCREENS) {
        return;
    }
    cv_ui_screen_t *s = &flow->screens[flow->screen_count];
    memset(s, 0, sizeof(*s));
    s->style           = style;
    s->is_sign_confirm = is_sign_confirm;
    s->is_blocked      = is_blocked;
    snprintf(s->title, sizeof(s->title), "%s", title ? title : "");
    snprintf(s->body, sizeof(s->body), "%s", body ? body : "");
    snprintf(s->footer, sizeof(s->footer), "%s", footer ? footer : "");
    s->screen_idx = flow->screen_count;
    flow->screen_count++;
}

bool cv_ui_tx_flow_build(cv_ui_tx_flow_t *flow, const cv_clear_sign_summary_t *summary)
{
    if (flow == NULL || summary == NULL) {
        return false;
    }
    memset(flow, 0, sizeof(*flow));

    /* Refusal screen: blind signing is ALWAYS blocked by default */
    if ((summary->warning_flags & CV_WARN_BLIND_SIGN_BLOCKED) != 0U) {
        flow->blind_sign_blocked = true;
        append_screen(flow, CV_UI_STYLE_DANGER,
                      "BLOCKED: BLIND SIGN",
                      "Cannot clear-sign this transaction. Signing refused.",
                      "SW1: Back  |  Signing Disabled",
                      false, true);
        flow->screens[0].total_screens = 1U;
        return true;
    }

    /* Bold warning screens appear FIRST before transaction details */
    if ((summary->warning_flags & CV_WARN_UNLIMITED_APPROVAL) != 0U) {
        append_screen(flow, CV_UI_STYLE_DANGER,
                      "WARNING: UNLIMITED",
                      "Spender can drain ALL tokens of this contract!",
                      "SW2: Continue  |  SW1: Back",
                      false, false);
    }
    if ((summary->warning_flags & CV_WARN_HIGH_FEE) != 0U) {
        append_screen(flow, CV_UI_STYLE_WARN,
                      "WARNING: HIGH FEE",
                      summary->fee,
                      "SW2: Continue  |  SW1: Back",
                      false, false);
    }

    /* Screen 1: Recipient (one detail per screen) */
    append_screen(flow, CV_UI_STYLE_NORMAL,
                  "1. Recipient",
                  summary->recipient,
                  "SW2: Next (Amount)",
                  false, false);

    /* Screen 2: Amount + Network */
    char amt_body[CV_UI_BODY_MAX];
    snprintf(amt_body, sizeof(amt_body), "%s\n%s", summary->network, summary->amount);
    append_screen(flow, CV_UI_STYLE_NORMAL,
                  "2. Amount",
                  amt_body,
                  "SW2: Next (Fee)  |  SW1: Back",
                  false, false);

    /* Screen 3: Network Fee */
    append_screen(flow, CV_UI_STYLE_NORMAL,
                  "3. Network Fee",
                  summary->fee,
                  "SW2: Next  |  SW1: Back",
                  false, false);

    /* Optional Extra Lines (e.g. ERC-20 Token Contract) */
    for (uint8_t i = 0U; i < summary->extra_line_count && i < CV_CLEAR_MAX_EXTRA_LINES; i++) {
        append_screen(flow, CV_UI_STYLE_NORMAL,
                      "Contract Detail",
                      summary->extra_lines[i],
                      "SW2: Next  |  SW1: Back",
                      false, false);
    }

    /* Final Screen: Hold SW3 (1.5s) to Sign */
    append_screen(flow, CV_UI_STYLE_CONFIRM,
                  "Hold SW3 to Sign",
                  "Hold SW3 (1.5s) to sign & broadcast",
                  "SW3 Hold: SIGN  |  SW1: Back",
                  true, false);

    for (uint8_t i = 0U; i < flow->screen_count; i++) {
        flow->screens[i].total_screens = flow->screen_count;
    }
    return true;
}

bool cv_ui_tx_flow_on_button(cv_ui_tx_flow_t *flow, cv_ui_button_t btn, uint32_t hold_ms)
{
    if (flow == NULL || flow->screen_count == 0U) {
        return false;
    }

    if (btn == CV_UI_BTN_DOWN) {
        if (flow->current_idx + 1U < flow->screen_count) {
            flow->current_idx++;
            if (flow->current_idx > flow->highest_viewed) {
                flow->highest_viewed = flow->current_idx;
            }
            if (flow->highest_viewed + 1U >= flow->screen_count) {
                flow->all_viewed = true;
            }
        }
        return false;
    }

    if (btn == CV_UI_BTN_UP) {
        if (flow->current_idx > 0U) {
            flow->current_idx--;
        }
        return false;
    }

    if (btn == CV_UI_BTN_CONFIRM_HOLD) {
        const cv_ui_screen_t *cur = &flow->screens[flow->current_idx];
        /* Hardened double-check: never approve if blocked or not all screens viewed */
        volatile uint32_t ok_1 =
            (!flow->blind_sign_blocked &&
             flow->all_viewed &&
             cur->is_sign_confirm &&
             !cur->is_blocked &&
             hold_ms >= CV_BTN_CONFIRM_HOLD_MS)
                ? CV_FI_TRUE
                : CV_FI_FALSE;
        cv_fi_barrier();
        volatile uint32_t ok_2 =
            (!flow->blind_sign_blocked &&
             flow->all_viewed &&
             cur->is_sign_confirm &&
             !cur->is_blocked &&
             hold_ms >= CV_BTN_CONFIRM_HOLD_MS)
                ? CV_FI_TRUE
                : CV_FI_FALSE;
        return (ok_1 == CV_FI_TRUE && ok_2 == CV_FI_TRUE);
    }

    return false;
}

const cv_ui_screen_t *cv_ui_tx_flow_current(const cv_ui_tx_flow_t *flow)
{
    if (flow == NULL || flow->screen_count == 0U) {
        return NULL;
    }
    return &flow->screens[flow->current_idx];
}

/* =========================================================================
 * Simple Setup, Shamir Backup & Passphrase Recovery Flow
 * ========================================================================= */
void cv_ui_setup_init(cv_ui_setup_flow_t *setup)
{
    if (setup == NULL) {
        return;
    }
    memset(setup, 0, sizeof(*setup));
    setup->step = CV_SETUP_STEP_CHOOSE_MODE;
    setup->mode = CV_SETUP_MODE_BIP39_12;
}

void cv_ui_setup_select_mode(cv_ui_setup_flow_t *setup, cv_setup_mode_t mode)
{
    if (setup == NULL) {
        return;
    }
    setup->mode             = mode;
    setup->current_share    = 0U;
    setup->current_word_idx = 0U;
    setup->verify_passed_count = 0U;

    switch (mode) {
        case CV_SETUP_MODE_BIP39_12:
            setup->total_shares = 1U; setup->threshold = 1U; setup->total_words = 12U;
            setup->step = CV_SETUP_STEP_SHOW_WORDS;
            break;
        case CV_SETUP_MODE_BIP39_24:
            setup->total_shares = 1U; setup->threshold = 1U; setup->total_words = 24U;
            setup->step = CV_SETUP_STEP_SHOW_WORDS;
            break;
        case CV_SETUP_MODE_SLIP39_2OF3:
            setup->total_shares = 3U; setup->threshold = 2U; setup->total_words = 20U;
            setup->step = CV_SETUP_STEP_SHOW_WORDS;
            break;
        case CV_SETUP_MODE_SLIP39_3OF5:
            setup->total_shares = 5U; setup->threshold = 3U; setup->total_words = 20U;
            setup->step = CV_SETUP_STEP_SHOW_WORDS;
            break;
        case CV_SETUP_MODE_RESTORE:
            setup->total_shares = 1U; setup->threshold = 1U; setup->total_words = 12U;
            setup->step = CV_SETUP_STEP_SET_PIN;
            break;
    }
}

void cv_ui_setup_on_button(cv_ui_setup_flow_t *setup, cv_ui_button_t btn)
{
    if (setup == NULL) {
        return;
    }

    switch (setup->step) {
        case CV_SETUP_STEP_CHOOSE_MODE:
            if (btn == CV_UI_BTN_DOWN) {
                setup->mode = (cv_setup_mode_t)(((unsigned int)setup->mode + 1U) % 5U);
            } else if (btn == CV_UI_BTN_UP) {
                setup->mode = (cv_setup_mode_t)(((unsigned int)setup->mode + 4U) % 5U);
            } else if (btn == CV_UI_BTN_CONFIRM_SHORT) {
                cv_ui_setup_select_mode(setup, setup->mode);
            }
            break;

        case CV_SETUP_STEP_SHOW_WORDS:
            if (btn == CV_UI_BTN_DOWN || btn == CV_UI_BTN_CONFIRM_SHORT) {
                if (setup->current_word_idx + 1U < setup->total_words) {
                    setup->current_word_idx++;
                } else if (setup->current_share + 1U < setup->total_shares) {
                    setup->current_share++;
                    setup->current_word_idx = 0U;
                } else {
                    setup->step = CV_SETUP_STEP_VERIFY_WORDS;
                }
            } else if (btn == CV_UI_BTN_UP && setup->current_word_idx > 0U) {
                setup->current_word_idx--;
            }
            break;

        case CV_SETUP_STEP_PASSPHRASE_TOGGLE:
            if (btn == CV_UI_BTN_UP || btn == CV_UI_BTN_DOWN) {
                setup->passphrase_enabled = !setup->passphrase_enabled;
            } else if (btn == CV_UI_BTN_CONFIRM_SHORT || btn == CV_UI_BTN_CONFIRM_HOLD) {
                setup->step = CV_SETUP_STEP_COMPLETE;
            }
            break;

        case CV_SETUP_STEP_VERIFY_WORDS:
        case CV_SETUP_STEP_SET_PIN:
        case CV_SETUP_STEP_COMPLETE:
            break;
    }
}

void cv_ui_setup_mark_word_verified(cv_ui_setup_flow_t *setup)
{
    if (setup == NULL || setup->step != CV_SETUP_STEP_VERIFY_WORDS) {
        return;
    }
    setup->verify_passed_count++;
    if (setup->verify_passed_count >= 3U) {
        setup->step = CV_SETUP_STEP_SET_PIN;
    }
}

void cv_ui_setup_mark_pin_set(cv_ui_setup_flow_t *setup)
{
    if (setup == NULL || setup->step != CV_SETUP_STEP_SET_PIN) {
        return;
    }
    setup->pin_set = true;
    setup->step    = CV_SETUP_STEP_PASSPHRASE_TOGGLE;
}

void cv_ui_setup_render(
    const cv_ui_setup_flow_t *setup,
    const char *active_word,
    cv_ui_screen_t *out_screen)
{
    if (setup == NULL || out_screen == NULL) {
        return;
    }
    memset(out_screen, 0, sizeof(*out_screen));
    out_screen->style = CV_UI_STYLE_NORMAL;

    switch (setup->step) {
        case CV_SETUP_STEP_CHOOSE_MODE: {
            static const char *const LABELS[5] = {
                "Create BIP-39 (12 words)",
                "Create BIP-39 (24 words)",
                "Shamir SLIP-39 (2-of-3)",
                "Shamir SLIP-39 (3-of-5)",
                "Restore Existing Wallet"
            };
            snprintf(out_screen->title, sizeof(out_screen->title), "ColdVault Setup");
            snprintf(out_screen->body, sizeof(out_screen->body), "%s", LABELS[(unsigned int)setup->mode]);
            snprintf(out_screen->footer, sizeof(out_screen->footer), "SW1/2: Select | SW3: OK");
            break;
        }
        case CV_SETUP_STEP_SHOW_WORDS:
            if (setup->total_shares > 1U) {
                snprintf(out_screen->title, sizeof(out_screen->title),
                         "Share %u/%u  Word %u/%u",
                         (unsigned)(setup->current_share + 1U),
                         (unsigned)setup->total_shares,
                         (unsigned)(setup->current_word_idx + 1U),
                         (unsigned)setup->total_words);
            } else {
                snprintf(out_screen->title, sizeof(out_screen->title),
                         "Backup Word %u/%u",
                         (unsigned)(setup->current_word_idx + 1U),
                         (unsigned)setup->total_words);
            }
            snprintf(out_screen->body, sizeof(out_screen->body), "%s",
                     active_word ? active_word : "");
            snprintf(out_screen->footer, sizeof(out_screen->footer), "Write down | SW2: Next");
            break;

        case CV_SETUP_STEP_VERIFY_WORDS:
            snprintf(out_screen->title, sizeof(out_screen->title),
                     "Verify Backup (%u/3)", (unsigned)(setup->verify_passed_count + 1U));
            snprintf(out_screen->body, sizeof(out_screen->body),
                     "Confirm written word on device");
            snprintf(out_screen->footer, sizeof(out_screen->footer), "SW3: Confirm Word");
            break;

        case CV_SETUP_STEP_SET_PIN:
            snprintf(out_screen->title, sizeof(out_screen->title), "Set Device PIN");
            snprintf(out_screen->body, sizeof(out_screen->body),
                     "Enter 6+ digit PIN (ATECC608B 8-fail wipe)");
            snprintf(out_screen->footer, sizeof(out_screen->footer), "SW3: Save PIN");
            break;

        case CV_SETUP_STEP_PASSPHRASE_TOGGLE:
            out_screen->style = setup->passphrase_enabled ? CV_UI_STYLE_WARN : CV_UI_STYLE_NORMAL;
            snprintf(out_screen->title, sizeof(out_screen->title), "Passphrase Wallet");
            snprintf(out_screen->body, sizeof(out_screen->body), "%s",
                     setup->passphrase_enabled
                         ? "ON: Hidden Wallet enabled"
                         : "OFF: Standard Wallet");
            snprintf(out_screen->footer, sizeof(out_screen->footer), "SW1/2: Toggle | SW3: Done");
            break;

        case CV_SETUP_STEP_COMPLETE:
            out_screen->style = CV_UI_STYLE_CONFIRM;
            snprintf(out_screen->title, sizeof(out_screen->title), "Wallet Ready");
            snprintf(out_screen->body, sizeof(out_screen->body), "Backup & PIN active");
            snprintf(out_screen->footer, sizeof(out_screen->footer), "ColdVault PCB_Rev1");
            break;
    }
}

/* =========================================================================
 * 3. Interactive Seed Backup Verification (Device-Only Candidate Words)
 * ========================================================================= */
static size_t split_mnemonic_words(
    const char *mnemonic,
    char words_out[CV_SEED_MAX_WORDS][CV_SEED_WORD_MAX_LEN])
{
    if (mnemonic == NULL) {
        return 0U;
    }
    size_t count = 0U;
    const char *p = mnemonic;
    while (*p != '\0' && count < CV_SEED_MAX_WORDS) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        size_t len = 0U;
        while (p[len] != '\0' && p[len] != ' ' && p[len] != '\t' &&
               p[len] != '\n' && p[len] != '\r') {
            if (len + 1U >= CV_SEED_WORD_MAX_LEN) {
                return 0U;
            }
            words_out[count][len] = p[len];
            len++;
        }
        words_out[count][len] = '\0';
        count++;
        p += len;
    }
    return count;
}

static bool build_verify_round_options(
    cv_seed_verify_t *v,
    const char *correct_word,
    const cv_trng_hal_t *trng)
{
    if (v == NULL || correct_word == NULL || correct_word[0] == '\0') {
        return false;
    }
    char cands[CV_SEED_VERIFY_OPTIONS][CV_SEED_WORD_MAX_LEN];
    memset(cands, 0, sizeof(cands));
    snprintf(cands[0], sizeof(cands[0]), "%s", correct_word);

    /* Select 3 distinct BIP-39 decoy words via unbiased CSPRNG */
    for (size_t i = 1U; i < CV_SEED_VERIFY_OPTIONS; i++) {
        bool found = false;
        for (unsigned int attempt = 0U; attempt < 64U; attempt++) {
            uint32_t idx = 0U;
            if (!cv_csprng_uniform(trng, 2048U, &idx)) {
                cv_memzero(cands, sizeof(cands));
                return false;
            }
            const char *w = cv_bip39_word_at((uint16_t)idx);
            if (w == NULL) {
                continue;
            }
            bool dup = false;
            for (size_t j = 0U; j < i; j++) {
                if (strcmp(cands[j], w) == 0) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                snprintf(cands[i], sizeof(cands[i]), "%s", w);
                found = true;
                break;
            }
        }
        if (!found) {
            cv_memzero(cands, sizeof(cands));
            return false;
        }
    }

    /* Unbiased Fisher-Yates shuffle of indices 0..3 */
    uint8_t order[CV_SEED_VERIFY_OPTIONS] = { 0U, 1U, 2U, 3U };
    for (size_t i = CV_SEED_VERIFY_OPTIONS - 1U; i > 0U; i--) {
        uint32_t j = 0U;
        if (!cv_csprng_uniform(trng, (uint32_t)(i + 1U), &j)) {
            cv_memzero(cands, sizeof(cands));
            return false;
        }
        uint8_t tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
    }

    for (size_t slot = 0U; slot < CV_SEED_VERIFY_OPTIONS; slot++) {
        snprintf(v->options[slot], sizeof(v->options[slot]), "%s", cands[order[slot]]);
        if (order[slot] == 0U) {
            v->correct_option_idx = (uint8_t)slot;
        }
    }
    cv_memzero(cands, sizeof(cands));
    return true;
}

void cv_seed_verify_zeroize(cv_seed_verify_t *v)
{
    if (v != NULL) {
        cv_memzero(v, sizeof(*v));
    }
}

bool cv_seed_verify_init(
    cv_seed_verify_t *v,
    const char *mnemonic,
    const cv_trng_hal_t *trng)
{
    if (v == NULL || mnemonic == NULL) {
        return false;
    }
    cv_seed_verify_zeroize(v);

    char words[CV_SEED_MAX_WORDS][CV_SEED_WORD_MAX_LEN];
    memset(words, 0, sizeof(words));
    size_t count = split_mnemonic_words(mnemonic, words);
    if (count < CV_SEED_VERIFY_ROUNDS || count > CV_SEED_MAX_WORDS) {
        cv_memzero(words, sizeof(words));
        return false;
    }

    /* Select 3 distinct word positions via partial Fisher-Yates */
    uint8_t pool[CV_SEED_MAX_WORDS];
    for (size_t i = 0U; i < count; i++) {
        pool[i] = (uint8_t)i;
    }
    for (size_t i = 0U; i < CV_SEED_VERIFY_ROUNDS; i++) {
        uint32_t offset = 0U;
        if (!cv_csprng_uniform(trng, (uint32_t)(count - i), &offset)) {
            cv_memzero(words, sizeof(words));
            cv_memzero(pool, sizeof(pool));
            return false;
        }
        size_t pick = i + (size_t)offset;
        uint8_t tmp = pool[i];
        pool[i] = pool[pick];
        pool[pick] = tmp;
        v->challenge_positions[i] = pool[i];
    }

    v->total_words = (uint8_t)count;
    v->round_idx   = 0U;
    bool ok = build_verify_round_options(v, words[v->challenge_positions[0]], trng);
    cv_memzero(words, sizeof(words));
    cv_memzero(pool, sizeof(pool));
    if (!ok) {
        cv_seed_verify_zeroize(v);
        return false;
    }
    v->active = true;
    return true;
}

uint8_t cv_seed_verify_current_position_1based(const cv_seed_verify_t *v)
{
    if (v == NULL || !v->active || v->round_idx >= CV_SEED_VERIFY_ROUNDS) {
        return 0U;
    }
    return (uint8_t)(v->challenge_positions[v->round_idx] + 1U);
}

bool cv_seed_verify_submit(
    cv_seed_verify_t *v,
    const char *mnemonic,
    uint8_t chosen_option,
    const cv_trng_hal_t *trng,
    bool *all_passed_out)
{
    if (all_passed_out != NULL) {
        *all_passed_out = false;
    }
    if (v == NULL || mnemonic == NULL || !v->active ||
        chosen_option >= CV_SEED_VERIFY_OPTIONS ||
        v->round_idx >= CV_SEED_VERIFY_ROUNDS) {
        return false;
    }

    /* Constant-time option index comparison */
    uint8_t diff = (uint8_t)(chosen_option ^ v->correct_option_idx);
    if (diff != 0U) {
        cv_seed_verify_zeroize(v);
        return false;
    }

    v->round_idx++;
    if (v->round_idx >= CV_SEED_VERIFY_ROUNDS) {
        cv_memzero(v->options, sizeof(v->options));
        v->correct_option_idx = 0U;
        v->active   = false;
        v->verified = true;
        if (all_passed_out != NULL) {
            *all_passed_out = true;
        }
        return true;
    }

    char words[CV_SEED_MAX_WORDS][CV_SEED_WORD_MAX_LEN];
    memset(words, 0, sizeof(words));
    size_t count = split_mnemonic_words(mnemonic, words);
    if (count != v->total_words) {
        cv_memzero(words, sizeof(words));
        cv_seed_verify_zeroize(v);
        return false;
    }
    bool ok = build_verify_round_options(v, words[v->challenge_positions[v->round_idx]], trng);
    cv_memzero(words, sizeof(words));
    if (!ok) {
        cv_seed_verify_zeroize(v);
        return false;
    }
    return true;
}

void cv_seed_verify_render(const cv_seed_verify_t *v, cv_ui_screen_t *out_screen)
{
    if (v == NULL || out_screen == NULL) {
        return;
    }
    memset(out_screen, 0, sizeof(*out_screen));
    out_screen->style = CV_UI_STYLE_NORMAL;
    if (!v->active) {
        snprintf(out_screen->title, sizeof(out_screen->title), "Verify Backup");
        snprintf(out_screen->body, sizeof(out_screen->body), "Verification inactive");
        return;
    }
    uint8_t pos1 = cv_seed_verify_current_position_1based(v);
    snprintf(out_screen->title, sizeof(out_screen->title),
             "Word #%u (%u/%u)",
             (unsigned)pos1,
             (unsigned)(v->round_idx + 1U),
             (unsigned)CV_SEED_VERIFY_ROUNDS);
    snprintf(out_screen->body, sizeof(out_screen->body),
             "1:%s 2:%s\n3:%s 4:%s",
             v->options[0], v->options[1], v->options[2], v->options[3]);
    snprintf(out_screen->footer, sizeof(out_screen->footer),
             "Pick matching # on PC");
}

/* =========================================================================
 * 4. Trezor-Style Scrambled 0-9 Blind PIN Matrix (8-50 digits)
 * ========================================================================= */
void cv_pin_matrix_zeroize(cv_pin_matrix_t *m)
{
    if (m != NULL) {
        cv_memzero(m, sizeof(*m));
    }
}

bool cv_pin_matrix_generate(
    cv_pin_matrix_t *m,
    cv_pin_purpose_t purpose,
    const cv_trng_hal_t *trng)
{
    if (m == NULL) {
        return false;
    }
    cv_pin_matrix_zeroize(m);
    for (uint8_t i = 0U; i < CV_PIN_MATRIX_KEYS; i++) {
        m->digits[i] = i;
    }
    /* Cryptographically unbiased Fisher-Yates shuffle over 0..9 */
    for (size_t i = CV_PIN_MATRIX_KEYS - 1U; i > 0U; i--) {
        uint32_t j = 0U;
        if (!cv_csprng_uniform(trng, (uint32_t)(i + 1U), &j)) {
            cv_pin_matrix_zeroize(m);
            return false;
        }
        uint8_t tmp = m->digits[i];
        m->digits[i] = m->digits[j];
        m->digits[j] = tmp;
    }
    m->purpose = purpose;
    m->active  = true;
    return true;
}

bool cv_pin_matrix_decode(
    cv_pin_matrix_t *m,
    const uint8_t *positions,
    size_t pos_len,
    char *pin_out,
    size_t pin_out_max)
{
    if (m == NULL) {
        return false;
    }
    bool ok = false;
    if (m->active &&
        positions != NULL &&
        pin_out != NULL &&
        pos_len >= CV_PIN_MATRIX_MIN_DIGITS &&
        pos_len <= CV_PIN_MATRIX_MAX_DIGITS &&
        pin_out_max > pos_len) {
        ok = true;
        for (size_t i = 0U; i < pos_len; i++) {
            uint8_t pos = positions[i];
            if (pos >= CV_PIN_MATRIX_KEYS) {
                ok = false;
                break;
            }
            uint8_t digit = m->digits[pos];
            if (digit >= CV_PIN_MATRIX_KEYS) {
                ok = false;
                break;
            }
            pin_out[i] = (char)('0' + digit);
        }
        if (ok) {
            pin_out[pos_len] = '\0';
        } else {
            cv_memzero(pin_out, pin_out_max);
        }
    }
    /* Ephemeral matrix is ALWAYS zeroized immediately after a decode attempt */
    cv_pin_matrix_zeroize(m);
    return ok;
}

void cv_pin_matrix_render(const cv_pin_matrix_t *m, cv_ui_screen_t *out_screen)
{
    if (m == NULL || out_screen == NULL) {
        return;
    }
    memset(out_screen, 0, sizeof(*out_screen));
    out_screen->style = CV_UI_STYLE_NORMAL;
    if (!m->active) {
        snprintf(out_screen->title, sizeof(out_screen->title), "PIN Keypad");
        snprintf(out_screen->body, sizeof(out_screen->body), "Matrix inactive");
        return;
    }
    const char *title = "Enter PIN";
    if (m->purpose == CV_PIN_PURPOSE_SETUP_NEW) {
        title = "Set New PIN (8-50)";
    } else if (m->purpose == CV_PIN_PURPOSE_SETUP_CONFIRM) {
        title = "Confirm New PIN";
    }
    snprintf(out_screen->title, sizeof(out_screen->title), "%s", title);
    snprintf(out_screen->body, sizeof(out_screen->body),
             "[%u] [%u] [%u]\n[%u] [%u] [%u]\n[%u] [%u] [%u]\n    [%u]",
             (unsigned)m->digits[0], (unsigned)m->digits[1], (unsigned)m->digits[2],
             (unsigned)m->digits[3], (unsigned)m->digits[4], (unsigned)m->digits[5],
             (unsigned)m->digits[6], (unsigned)m->digits[7], (unsigned)m->digits[8],
             (unsigned)m->digits[9]);
    snprintf(out_screen->footer, sizeof(out_screen->footer),
             "Tap matching dots on PC");
}
