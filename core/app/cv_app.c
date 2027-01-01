#include "cv_app.h"
#include <stdio.h>
#include <string.h>
#include "cv_ble.h"
#include "cv_board.h"
#include "cv_btc.h"
#include "cv_coin_registry.h"
#include "cv_gfx.h"
#include "cv_version.h"
#include "cv_wallet_fsm.h"
#include "cv_wire_proto.h"

#define WHITE 0xFFFFU
#define GREY  0x8C71U
#define DARK  0x2124U
#define AMBER 0xFD20U
#define RED   0xF9A6U
#define GREEN 0x4EE9U
#define BLACK 0x0000U
#define BACK_HOLD_MS 900U
#define OFF_HOLD_MS  2000U          /* right button, off and on */
#define RADIO_IDLE_MS 600000U       /* nobody connected: save the battery */
#define PASS_MAX 50U
#define SETUP_TIMEOUT_MS 900000U    /* words must not stay on a forgotten screen */

typedef enum {
    S_HALT, S_WELCOME, S_INTRO, S_WORD, S_VERIFY, S_COUNT, S_TYPE, S_PIN, S_HOME, S_ERASE,
    S_REVIEW, S_ADDRESS, S_NOTE, S_WIPED, S_DAMAGED, S_UPDATE, S_OFF,
    S_BT, S_BT_PAIR, S_BT_CODE, S_BT_FORGET,
    S_PASS, S_PASS_CHECK, S_PASS_CODE
} scr_t;
typedef enum { D_NONE, D_PIN, D_PASS } deferred_t;

static struct {
    const cv_app_platform_t *pf;
    cv_wallet_fsm_t fsm;
    cv_wire_reasm_t rx;
    scr_t scr, note_next;
    bool dirty, down[3], fired[3];
    uint32_t down_ms[3];
    unsigned sel, word_idx;
    uint64_t last_key;
    bool restoring;
    /* restore typing */
    char phrase[CV_BIP39_MAX_MNEMONIC_LEN];
    char prefix[12];
    unsigned words_total, words_done;
    /* pin */
    cv_pin_purpose_t purpose;
    uint8_t pin[CV_PIN_MATRIX_MAX_DIGITS];
    unsigned pin_len, digit;
    uint64_t wait_until;
    uint32_t wait_shown;
    char pin_msg[40];
    deferred_t deferred;
    unsigned defer_ticks;
    /* passphrase */
    char pass[PASS_MAX + 1U];
    unsigned pass_set;
    /* host */
    uint16_t pending;
    bool link, owner;               /* false USB, true radio: of this message, of the open request */
    cv_radio_t radio;
    uint64_t radio_since;
    char code[7];
    cv_tx_request_t req;
    char address[CV_CLEAR_MAX_TEXT];
    const cv_coin_adapter_t *coin;
    char note1[32], note2[96];
    uint16_t note_color;
} A;

static uint64_t now(void) { return A.pf->vault->get_uptime_ms(); }
/* A PIN screen while the wallet is open is part of changing the PIN. */
static bool changing(void) { return A.scr == S_PIN && A.fsm.state == CV_STATE_IDLE; }
static bool on_pass(scr_t s) { return s == S_PASS || s == S_PASS_CHECK; }
static void to(scr_t s)
{
    if (!on_pass(s)) { cv_memzero(A.pass, sizeof(A.pass)); }       /* however the screen is left */
    if (s != S_PIN) { cv_memzero(A.pin, sizeof(A.pin)); A.pin_len = 0U; cv_fsm_change_pin_cancel(&A.fsm); }
    A.scr = s;
    A.dirty = true;
}

/* ---------------------------------------------------------------- replies */
static uint8_t g_packets[40U * CV_WIRE_PKT_SIZE];      /* the longest answer is 20 Bitcoin signatures */
static void begin(uint16_t cmd) { A.pending = cmd; A.owner = A.link; }
static void reply_on(bool radio, uint16_t cmd, const uint8_t *d, size_t n)
{
    if (radio) { cv_ble_reply(cmd, d, n); return; }
    uint8_t *pk = g_packets;
    size_t cnt = 0U;
    if (cv_wire_encode_packets(cmd, 0U, d, (uint16_t)n, pk, 40U, &cnt) != CV_WIRE_OK) { return; }
    for (size_t i = 0U; i < cnt; i++) { A.pf->send_packet(pk + (i * CV_WIRE_PKT_SIZE)); }
}
static void reply(uint16_t cmd, const uint8_t *d, size_t n) { reply_on(A.link, cmd, d, n); }
static void fail_on(bool radio, int code, const char *why)
{
    uint8_t b[96];
    size_t n = strlen(why);
    if (n > sizeof(b) - 1U) { n = sizeof(b) - 1U; }
    b[0] = (uint8_t)code;
    memcpy(b + 1, why, n);
    reply_on(radio, CV_APP_ERROR, b, n + 1U);
}
static void fail(int code, const char *why)
{
    bool to_radio = (A.pending != 0U) ? A.owner : A.link;
    A.pending = 0U;
    fail_on(to_radio, code, why);
}
/* Turns down a new message without touching the request already on screen. */
static void refuse(int code, const char *why)
{
    fail_on(A.link, code, why);
}
static void done(const uint8_t *d, size_t n)
{
    uint16_t c = A.pending;
    A.pending = 0U;
    if (c != 0U) { reply_on(A.owner, (uint16_t)(c | 0x8000U), d, n); }
}
static void on_sig(uint16_t coin, const uint8_t *sig, size_t n) { (void)coin; done(sig, n); }
static void on_err(int code, const char *why) { if (A.pending != 0U) { fail(code, why); } }
static const cv_fsm_callbacks_t g_cb = { .host_send_signature = on_sig, .host_send_error = on_err };

static void note(const char *a, const char *b, uint16_t color, scr_t next)
{
    snprintf(A.note1, sizeof(A.note1), "%s", a);
    snprintf(A.note2, sizeof(A.note2), "%s", b);
    A.note_color = color;
    A.note_next = next;
    to(S_NOTE);
}

/* ---------------------------------------------------------------- drawing */
static void frame(const char *title, uint16_t c, const char *l, const char *ok, const char *r)
{
    cv_gfx_clear(BLACK);
    cv_gfx_center(12, 2, title, c);
    cv_gfx_rect(16, 34, 208, 1, DARK);
    if (l != NULL) { (void)cv_gfx_text(6, 224, 1, l, GREY); }
    if (ok != NULL) { cv_gfx_center(224, 1, ok, WHITE); }
    if (r != NULL) { (void)cv_gfx_text(235 - ((int)strlen(r) * 6), 224, 1, r, GREY); }
}
static void menu(const char *const *items, unsigned n)
{
    for (unsigned i = 0U; i < n; i++) {
        int y = (n > 5U) ? 48 + ((int)i * 29) : (n > 4U) ? 50 + ((int)i * 34) : 62 + ((int)i * 40);
        if (i == A.sel) { cv_gfx_rect(12, (n > 5U) ? y - 6 : y - 9, 216, (n > 5U) ? 26 : 32, AMBER); }
        cv_gfx_center(y, 2, items[i], (i == A.sel) ? BLACK : WHITE);
    }
}
static void word_at(const char *m, unsigned idx, char out[16])
{
    unsigned i = 0U;
    size_t n = 0U;
    for (; *m != '\0' && i < idx; m++) { if (*m == ' ') { i++; } }
    while (*m != '\0' && *m != ' ' && n < 15U) { out[n++] = *m++; }
    out[n] = '\0';
}
/* Choices while typing a word: next letters, or whole words once few remain. */
static unsigned choices(char out[26][12], bool *whole)
{
    size_t pl = strlen(A.prefix);
    unsigned words = 0U, letters = 0U;
    for (uint16_t i = 0U; i < 2048U; i++) {
        const char *w = cv_bip39_word_at(i);
        if (strncmp(w, A.prefix, pl) == 0) { words++; }
    }
    *whole = (pl >= 2U && words <= 8U) || words == 1U;
    for (uint16_t i = 0U; i < 2048U; i++) {
        const char *w = cv_bip39_word_at(i);
        if (strncmp(w, A.prefix, pl) != 0) { continue; }
        if (*whole) {
            snprintf(out[letters++], 12U, "%s", w);
        } else if (w[pl] != '\0' && (letters == 0U || out[letters - 1U][0] != w[pl])) {
            out[letters][0] = w[pl];
            out[letters++][1] = '\0';
        }
        if (letters == 26U) { break; }
    }
    return letters;
}
/* Typing a passphrase: the characters of one set, then ways to the space and the other sets. */
#define PASS_SETS 4U
static const char *const PASS_CHARS[PASS_SETS] = {
    "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789", "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
};
static const char *const PASS_NAMES[PASS_SETS] = { "abc", "ABC", "123", "#+=" };
static unsigned pass_count(void) { return (unsigned)strlen(PASS_CHARS[A.pass_set]) + PASS_SETS; }
/* What choice i does: a character to add, or 0 and the set to switch to. */
static char pass_choice(unsigned i, unsigned *set)
{
    unsigned n = (unsigned)strlen(PASS_CHARS[A.pass_set]);
    if (i < n) { return PASS_CHARS[A.pass_set][i]; }
    if (i == n + PASS_SETS - 1U) { return ' '; }               /* one step left of the first character */
    i -= n;
    *set = (i >= A.pass_set) ? i + 1U : i;
    return '\0';
}
static void pass_label(unsigned i, char out[8])
{
    unsigned set = 0U;
    char c = pass_choice(i, &set);
    if (c == '\0') { snprintf(out, 8U, "%s", PASS_NAMES[set]); }
    else if (c == ' ') { snprintf(out, 8U, "space"); }
    else { out[0] = c; out[1] = '\0'; }
}
/* 17 characters a line; a space is drawn as a low bar, so that it can be seen and counted. */
static void pass_text(int y, bool cursor)
{
    size_t n = strlen(A.pass);
    for (size_t i = 0U; i < n + (cursor ? 1U : 0U); i++) {
        int x = 18 + ((int)(i % 17U) * 12), row = y + ((int)(i / 17U) * 20);
        char c[2] = { (i < n) ? A.pass[i] : '\0', '\0' };
        if (i == n) { cv_gfx_rect(x, row + 16, 10, 2, GREY); }
        else if (c[0] == ' ') { cv_gfx_rect(x, row + 10, 10, 4, AMBER); }
        else { (void)cv_gfx_text(x, row, 2, c, WHITE); }
    }
}
static unsigned pages(void) { return A.fsm.review_total_pages; }

static void draw_review(void)
{
    const cv_clear_sign_summary_t *s = &A.fsm.pending_summary;
    unsigned p = A.fsm.review_page, n = pages();
    bool approve = strcmp(s->token_symbol, "APPROVE") == 0;
    char t[40];
    snprintf(t, sizeof(t), "%u of %u", p + 1U, n);
    bool last = (p + 1U == n);
    frame(last ? "Sign?" : "Review", AMBER, "hold < reject", last ? NULL : t, last ? "hold OK sign" : "next >");
    if (p == 0U) {
        cv_gfx_center(56, 1, approve ? "Allow spending of" : "You are sending", GREY);
        (void)cv_gfx_wrap(18, 84, (strlen(s->amount) > 34U) ? 1 : 2, 208, s->amount,
                          ((s->warning_flags & CV_WARN_UNLIMITED_APPROVAL) != 0U) ? RED : WHITE);
        if ((s->warning_flags & CV_WARN_UNLIMITED_APPROVAL) != 0U) {
            (void)cv_gfx_wrap(18, 130, 2, 208, "This lets them take all of this token.", RED);
        }
    } else if (p == 1U) {
        cv_gfx_center(56, 1, approve ? "Spender" : "To", GREY);
        (void)cv_gfx_wrap(18, 80, 2, 204, s->recipient, WHITE);
    } else if (p == 2U) {
        cv_gfx_center(56, 1, "Network", GREY);
        (void)cv_gfx_wrap(18, 84, 2, 208, s->network, WHITE);
    } else if (!last) {
        cv_gfx_center(56, 1, "Details", GREY);
        (void)cv_gfx_wrap(18, 80, 2, 204, s->extra_lines[p - 3U], WHITE);
    } else {
        cv_gfx_center(56, 1, "Network fee", GREY);
        int y = cv_gfx_wrap(18, 84, 2, 208, s->fee, WHITE);
        if ((s->warning_flags & CV_WARN_HIGH_FEE) != 0U) {
            (void)cv_gfx_wrap(18, y + 14, 2, 208, "Warning: very high fee", RED);
        }
    }
    if (A.down[CV_KEY_OK] && last) {
        uint32_t held = (uint32_t)now() - A.down_ms[CV_KEY_OK];
        int w = (int)((held * 208U) / CV_BTN_CONFIRM_HOLD_MS);
        cv_gfx_rect(16, 206, (w > 208) ? 208 : w, 8, GREEN);
    }
}

static void draw(void)
{
    char t[96];
    switch (A.scr) {
        case S_HALT:
            frame("Stopped", RED, NULL, NULL, NULL);
            (void)cv_gfx_wrap(18, 70, 2, 208, "A security check failed. Do not use this device.", WHITE);
            break;
        case S_DAMAGED:
            frame("Storage damaged", RED, NULL, "hold OK erase", NULL);
            (void)cv_gfx_wrap(18, 60, 2, 208, "The saved wallet cannot be read. Erase it, then restore with your written words.", WHITE);
            break;
        case S_UPDATE:
            frame("Update firmware?", AMBER, "hold < back", "hold OK yes", NULL);
            (void)cv_gfx_wrap(18, 60, 2, 208, "The device restarts and waits for signed firmware. Have your written words ready.", WHITE);
            break;
        case S_WELCOME: {
            static const char *const m[2] = { "New wallet", "Restore wallet" };
            frame("Azael", AMBER, "<", "OK", ">");
            menu(m, 2U);
            if (A.pf->notice != NULL) { (void)cv_gfx_wrap(18, 160, 1, 208, A.pf->notice, RED); }
            else { cv_logo(95, 154); }
            break;
        }
        case S_INTRO:
            frame("Your 24 words", AMBER, "hold < back", "OK", NULL);
            (void)cv_gfx_wrap(18, 50, 2, 208, "Write them on paper. Anyone who has them has your money. They are never shown on your computer.", WHITE);
            break;
        case S_WORD: {
            char w[16];
            word_at(A.fsm.onboarding_mnemonic, A.word_idx, w);
            frame("Write this down", AMBER, "< previous", NULL, "next >");
            snprintf(t, sizeof(t), "Word %u of 24", A.word_idx + 1U);
            cv_gfx_center(66, 2, t, GREY);
            cv_gfx_center(112, 4, w, WHITE);
            break;
        }
        case S_VERIFY: {
            const cv_seed_verify_t *v = &A.fsm.seed_verify;
            const char *m[4] = { v->options[0], v->options[1], v->options[2], v->options[3] };
            snprintf(t, sizeof(t), "Word %u?", (unsigned)cv_seed_verify_current_position_1based(v));
            frame(t, AMBER, "<", "OK", ">");
            menu(m, 4U);
            break;
        }
        case S_COUNT: {
            static const char *const m[2] = { "12 words", "24 words" };
            frame("How many?", AMBER, "hold < back", "OK", ">");
            menu(m, 2U);
            break;
        }
        case S_TYPE: {
            char c[26][12];
            bool whole = false;
            unsigned n = choices(c, &whole);
            snprintf(t, sizeof(t), "Word %u of %u", A.words_done + 1U, A.words_total);
            frame(t, AMBER, "hold < undo", "OK", ">");
            snprintf(t, sizeof(t), "%s_", A.prefix);
            cv_gfx_center(58, 3, t, WHITE);
            if (n > 0U) {
                unsigned s = A.sel % n;
                cv_gfx_rect(20, 112, 200, 48, AMBER);
                cv_gfx_center(whole ? 126 : 122, whole ? 3 : 4, c[s], BLACK);
                cv_gfx_center(180, 2, c[(s + 1U) % n], GREY);
            }
            break;
        }
        case S_PIN: {
            const char *title = (A.purpose == CV_PIN_PURPOSE_UNLOCK) ? "Enter PIN"
                              : (A.purpose == CV_PIN_PURPOSE_CHANGE_VERIFY) ? "Current PIN"
                              : (A.purpose == CV_PIN_PURPOSE_SETUP_NEW) ? (A.fsm.changing_pin ? "New PIN" : "Choose a PIN") : "Repeat PIN";
            frame(title, AMBER, (changing() && A.pin_len == 0U) ? "hold < back" : "hold < undo", (A.pin_len >= CV_PIN_MIN_LEN) ? "hold OK done" : NULL, "< >");
            if (A.deferred == D_PIN) { cv_gfx_center(110, 3, "Checking", WHITE); break; }
            uint64_t n = now();
            if (A.wait_until > n) {
                snprintf(t, sizeof(t), "Wait %lu s", (unsigned long)((A.wait_until - n + 999U) / 1000U));
                cv_gfx_center(104, 3, t, RED);
            } else {
                if (A.pin_len <= 8U) {
                    for (unsigned i = 0U; i < 8U; i++) {
                        cv_gfx_rect(22 + ((int)i * 25), 62, 16, (i < A.pin_len) ? 16 : 3, (i < A.pin_len) ? WHITE : GREY);
                    }
                } else {
                    for (unsigned i = 0U; i < A.pin_len; i++) {
                        cv_gfx_rect(21 + ((int)(i % 25U) * 8), 58 + ((int)(i / 25U) * 12), 6, 8, WHITE);
                    }
                }
                if (A.pin_len < sizeof(A.pin)) {
                    t[0] = (char)('0' + A.digit); t[1] = '\0';
                    cv_gfx_rect(92, 100, 56, 68, AMBER);
                    cv_gfx_center(108, 7, t, BLACK);
                }
            }
            if (A.pin_msg[0] != '\0') { cv_gfx_center(190, 1, A.pin_msg, RED); }
            else if (A.purpose == CV_PIN_PURPOSE_SETUP_NEW || A.purpose == CV_PIN_PURPOSE_SETUP_CONFIRM) { cv_gfx_center(190, 1, "8 to 50 digits. OK adds a digit.", GREY); }
            break;
        }
        case S_HOME: {
            static const char *const m[6] = { "Ready", "Lock now", "Bluetooth", "Passphrase", "Change PIN", "Erase device" };
            frame(A.fsm.hidden ? "Passphrase wallet" : "Azael", AMBER, "<", (A.sel == 0U) ? NULL : "OK", ">");
            if (A.sel == 0U) {
                cv_logo(95, 42);
                cv_gfx_center(100, 4, "Ready", GREEN);
                cv_gfx_center(146, 1, "Use the Azael app to send", GREY);
                cv_gfx_center(160, 1, "and receive", GREY);
                cv_gfx_center(190, 1, "Hold > to switch off", GREY);
            } else { menu(m, 6U); }
            if (A.sel == 0U && A.radio == CV_RADIO_CONNECTED) { cv_gfx_center(206, 1, "Bluetooth connected", GREEN); }
            else if (A.sel == 0U && A.radio != CV_RADIO_OFF) { cv_gfx_center(206, 1, "Bluetooth on", GREY); }
            break;
        }
        case S_BT: {
            static const char *const state[7] = { "Off", "Starting", "Preparing, keep the power on", "On, not connected", "Connected", "Slide the Bluetooth switch on", "The radio does not answer" };
            const char *m[3] = { (A.radio == CV_RADIO_OFF || A.radio >= CV_RADIO_NO_POWER) ? "Turn on" : "Turn off", "Pair an app", "Forget all" };
            frame("Bluetooth", AMBER, "hold < back", "OK", ">");
            cv_gfx_center(44, 1, state[A.radio], (A.radio == CV_RADIO_CONNECTED) ? GREEN : ((A.radio >= CV_RADIO_NO_POWER) ? RED : GREY));
            menu(m, 3U);
            snprintf(t, sizeof(t), "Paired apps: %u", cv_ble_peers());
            cv_gfx_center(196, 1, t, GREY);
            break;
        }
        case S_BT_PAIR:
            frame("Pair an app", AMBER, "hold < cancel", NULL, NULL);
            (void)cv_gfx_wrap(18, 60, 2, 208, (A.radio == CV_RADIO_STARTING || A.radio == CV_RADIO_LOADING) ? "Preparing. Keep the power on." : "In the Azael app, choose Pair by Bluetooth.", WHITE);
            break;
        case S_BT_CODE:
            frame("Same code?", AMBER, "hold < differs", "hold OK same", NULL);
            cv_gfx_center(56, 1, "The app must show exactly this", GREY);
            cv_gfx_center(92, 5, A.code, WHITE);
            (void)cv_gfx_wrap(18, 150, 2, 208, "If it differs, someone is listening in.", RED);
            break;
        case S_BT_FORGET:
            frame("Forget all?", AMBER, "hold < back", "hold OK yes", NULL);
            (void)cv_gfx_wrap(18, 60, 2, 208, "Every paired app must be paired again.", WHITE);
            break;
        case S_PASS: {
            char l[8];
            unsigned n = pass_count(), s = A.sel % n;
            snprintf(t, sizeof(t), "Passphrase %u/%u", (unsigned)strlen(A.pass), PASS_MAX);
            frame(t, AMBER, "hold < undo", (A.pass[0] != '\0') ? "hold OK done" : "OK", "< >");
            pass_text(44, true);
            pass_label(s, l);
            cv_gfx_rect(60, 118, 120, 48, AMBER);
            cv_gfx_center((strlen(l) > 1U) ? 134 : 122, (strlen(l) > 1U) ? 2 : 5, l, BLACK);
            pass_label((s + n - 1U) % n, l);
            (void)cv_gfx_text(28 - ((int)strlen(l) * 3), 138, 1, l, GREY);
            pass_label((s + 1U) % n, l);
            (void)cv_gfx_text(212 - ((int)strlen(l) * 3), 138, 1, l, GREY);
            cv_gfx_center(186, 1, "OK adds. < from the start: space,", GREY);
            cv_gfx_center(200, 1, "then capitals, digits, symbols", GREY);
            break;
        }
        case S_PASS_CHECK:
            frame("Is this right?", AMBER, "hold < change", NULL, "hold OK open");
            if (A.deferred == D_PASS) { cv_gfx_center(110, 3, "Opening", WHITE); break; }
            pass_text(48, false);
            (void)cv_gfx_wrap(18, 122, 1, 208, "A low bar is a space.", GREY);
            (void)cv_gfx_wrap(18, 142, 1, 208, "Any other spelling opens a different, empty wallet. Nobody can recover a lost passphrase. Write it down, away from your words.", WHITE);
            break;
        case S_PASS_CODE:
            frame("Wallet code", AMBER, NULL, "OK", NULL);
            cv_gfx_center(62, 4, A.note1, WHITE);
            (void)cv_gfx_wrap(18, 116, 1, 208, "Write this code down. The same passphrase always shows the same code. If it is not the one you know, lock the device and type again.", WHITE);
            (void)cv_gfx_wrap(18, 180, 1, 208, "Locking returns to your normal wallet.", GREY);
            break;
        case S_ERASE:
            frame("Erase device?", RED, "hold < back", NULL, "hold OK erase");
            (void)cv_gfx_wrap(18, 56, 2, 208, "This removes the wallet. Only your written words can bring it back.", WHITE);
            break;
        case S_REVIEW: draw_review(); break;
        case S_ADDRESS:
            frame("Your address", AMBER, "hold < differs", NULL, "OK matches");
            cv_gfx_center(48, 1, A.coin->name, GREY);
            (void)cv_gfx_wrap(18, 70, 2, 204, A.address, WHITE);
            break;
        case S_NOTE:
            frame(A.note1, A.note_color, NULL, "OK", NULL);
            (void)cv_gfx_wrap(18, 70, 2, 208, A.note2, WHITE);
            break;
        case S_OFF: cv_gfx_clear(BLACK); break;
        case S_WIPED:
            frame("Device erased", RED, NULL, "hold OK", NULL);
            (void)cv_gfx_wrap(18, 60, 2, 208, "Too many wrong PINs. Restore with your written words.", WHITE);
            break;
    }
}

/* ------------------------------------------------------------------ logic */
static void new_digit(void)
{
    /* A random start, so counting clicks reveals nothing. The main chip's own generator is enough
     * for this, and unlike the other chips it can never hold up the buttons. */
    uint8_t d[16];
    A.digit = 0U;
    if (cv_platform_random(d, sizeof(d)) == 0) {
        for (unsigned i = 0U; i < sizeof(d); i++) { if (d[i] < 250U) { A.digit = d[i] % 10U; break; } }
    }
    cv_memzero(d, sizeof(d));
}
static void pin_start(cv_pin_purpose_t p)
{
    cv_memzero(A.pin, sizeof(A.pin));
    A.pin_len = 0U;
    A.purpose = p;
    new_digit();
    to(S_PIN);
}
static void typing_clear(void);
static void setup_abort(void)
{
    typing_clear();
    cv_memzero(A.pin, sizeof(A.pin));
    A.pin_len = 0U;
    A.pin_msg[0] = '\0';
    A.sel = 0U;
    cv_fsm_setup_abort(&A.fsm);
    to(S_WELCOME);
}
static void typing_clear(void)
{
    cv_memzero(A.phrase, sizeof(A.phrase));
    cv_memzero(A.prefix, sizeof(A.prefix));
    A.words_done = 0U;
}
static void enter_state(void)      /* pick the screen that matches the FSM */
{
    A.sel = 0U;
    switch (A.fsm.state) {
        case CV_STATE_BOOT_VERIFY: to(S_HALT); break;
        case CV_STATE_ONBOARDING:
            to((cv_vault_status() == CV_VAULT_ERR_NOT_PROVISIONED) ? S_WELCOME : S_DAMAGED);
            break;
        case CV_STATE_LOCKED:      pin_start(CV_PIN_PURPOSE_UNLOCK); break;
        case CV_STATE_IDLE:        to(S_HOME); break;
        case CV_STATE_WIPED:       to(S_WIPED); break;
        default:                   to(S_REVIEW); break;
    }
}
static void event(cv_fsm_event_type_t type, uint32_t hold)
{
    cv_fsm_event_t e;
    memset(&e, 0, sizeof(e));
    e.type = type;
    e.now_ms = now();
    e.data.hold_duration_ms = hold;
    cv_fsm_handle_event(&A.fsm, &e);
}

/* The first PINs a thief tries: one repeated digit, or a run up or down. */
static bool weak_pin(void)
{
    bool same = true, up = true, down = true;
    for (unsigned i = 1U; i < A.pin_len; i++) {
        same = same && (A.pin[i] == A.pin[i - 1U]);
        up   = up && (A.pin[i] == A.pin[i - 1U] + 1U);
        down = down && (A.pin[i] + 1U == A.pin[i - 1U]);
    }
    return same || up || down;
}

static void pin_submit(void)
{
    if (A.purpose == CV_PIN_PURPOSE_SETUP_NEW && weak_pin()) {
        snprintf(A.pin_msg, sizeof(A.pin_msg), "Too easy to guess. Pick another.");
        pin_start(CV_PIN_PURPOSE_SETUP_NEW);
        return;
    }
    const cv_trng_hal_t *rng = A.pf->vault->trng;
    uint8_t pos[CV_PIN_MATRIX_MAX_DIGITS];
    uint32_t left = 0U, wait = 0U;
    /* The FSM takes positions on a scrambled pad; map our digits onto it. */
    if (A.purpose != CV_PIN_PURPOSE_SETUP_CONFIRM &&
        !cv_fsm_pin_matrix_start(&A.fsm, A.purpose, rng)) {
        note("Error", "The random generator or a security chip failed.", RED, S_HALT);
        return;
    }
    for (unsigned i = 0U; i < A.pin_len; i++) {
        for (uint8_t k = 0U; k < 10U; k++) { if (A.fsm.pin_matrix.digits[k] == A.pin[i]) { pos[i] = k; } }
    }
    unsigned n = A.pin_len;
    const bool was_open = A.fsm.state == CV_STATE_IDLE;
    cv_memzero(A.pin, sizeof(A.pin));
    A.pin_len = 0U;
    cv_vault_err_t rc = cv_fsm_pin_matrix_submit(&A.fsm, A.purpose, pos, n, rng, now(), &left, &wait);
    cv_memzero(pos, sizeof(pos));
    A.pin_msg[0] = '\0';
    const bool change = A.fsm.state == CV_STATE_IDLE && was_open;
    if (A.purpose == CV_PIN_PURPOSE_CHANGE_VERIFY && rc == CV_VAULT_OK) {
        pin_start(CV_PIN_PURPOSE_SETUP_NEW);
    } else if (change && A.purpose == CV_PIN_PURPOSE_SETUP_CONFIRM && rc != CV_VAULT_ERR_WRONG_PIN) {
        A.sel = 0U;
        if (rc == CV_VAULT_OK) { note("PIN changed", "Only the new PIN opens this device now.", GREEN, S_HOME); }
        else { note("Not changed", "The new PIN could not be saved. The old one still works.", RED, S_HOME); }
    } else if (change && A.purpose == CV_PIN_PURPOSE_SETUP_NEW && rc != CV_VAULT_OK) {
        note("Error", "Could not start. The old PIN still works.", RED, S_HOME);
    } else if (A.purpose == CV_PIN_PURPOSE_UNLOCK || A.purpose == CV_PIN_PURPOSE_CHANGE_VERIFY) {   /* a wrong current PIN locks */
        if (A.fsm.state != CV_STATE_LOCKED) { enter_state(); return; }
        A.wait_until = now() + wait;
        if (rc == CV_VAULT_ERR_WRONG_PIN) {
            snprintf(A.pin_msg, sizeof(A.pin_msg), "Wrong PIN. %lu tries left.", (unsigned long)left);
        } else if (rc != CV_VAULT_ERR_BACKOFF_ACTIVE) {
            snprintf(A.pin_msg, sizeof(A.pin_msg), "Chip fault %d. Restart it, then retry.", -(int)rc);
        }
        pin_start(CV_PIN_PURPOSE_UNLOCK);
    } else if (A.purpose == CV_PIN_PURPOSE_SETUP_NEW) {
        if (rc == CV_VAULT_OK) { pin_start(CV_PIN_PURPOSE_SETUP_CONFIRM); }
        else { setup_abort(); note("Error", "Could not start. Try again.", RED, S_WELCOME); }
    } else if (rc == CV_VAULT_OK) {
        typing_clear();
        A.sel = 0U;
        note(A.restoring ? "Wallet restored" : "Wallet created", "Keep your words offline and safe.", GREEN, S_HOME);
    } else if (rc == CV_VAULT_ERR_WRONG_PIN) {
        snprintf(A.pin_msg, sizeof(A.pin_msg), "The PINs did not match.");
        pin_start(CV_PIN_PURPOSE_SETUP_NEW);
    } else {
        setup_abort();
        note("Error", "The wallet could not be saved. Nothing was kept.", RED, S_WELCOME);
    }
}

static void type_ok(void)
{
    char c[26][12];
    bool whole = false;
    unsigned n = choices(c, &whole);
    if (n == 0U) { return; }
    unsigned s = A.sel % n;
    A.sel = 0U;
    if (!whole) {
        size_t l = strlen(A.prefix);
        if (l + 1U < sizeof(A.prefix)) { A.prefix[l] = c[s][0]; A.prefix[l + 1U] = '\0'; }
        return;
    }
    size_t l = strlen(A.phrase);
    snprintf(A.phrase + l, sizeof(A.phrase) - l, "%s%s", (l > 0U) ? " " : "", c[s]);
    A.prefix[0] = '\0';
    if (++A.words_done < A.words_total) { return; }
    bool ok = cv_fsm_restore(&A.fsm, A.phrase);
    typing_clear();
    A.pin_msg[0] = '\0';
    if (ok) { pin_start(CV_PIN_PURPOSE_SETUP_NEW); }
    else { note("Check your words", "These words do not form a valid phrase. Nothing was saved.", RED, S_WELCOME); }
}
static void type_undo(void)
{
    size_t l = strlen(A.prefix);
    A.sel = 0U;
    if (l > 0U) { A.prefix[l - 1U] = '\0'; return; }
    if (A.words_done == 0U) { typing_clear(); to(S_WELCOME); return; }
    char *sp = strrchr(A.phrase, ' ');
    if (sp != NULL) { *sp = '\0'; } else { A.phrase[0] = '\0'; }
    A.words_done--;
}
static void pass_open(void)
{
    uint8_t code[4];
    if (A.scr != S_PASS_CHECK) { return; }                     /* locked in the meantime */
    if (!cv_fsm_open_passphrase(&A.fsm, A.pass, sizeof(A.pass), code, now())) {
        cv_fsm_lock_and_wipe_ram(&A.fsm);
        enter_state();
        note("Not opened", "The passphrase wallet could not be opened. Unlock and try again.", RED, A.scr);
        return;
    }
    for (unsigned i = 0U, p = 0U; i < 4U; i++) {
        if (i == 2U) { A.note1[p++] = ' '; }
        A.note1[p++] = "0123456789ABCDEF"[code[i] >> 4];
        A.note1[p++] = "0123456789ABCDEF"[code[i] & 15U];
        A.note1[p] = '\0';
    }
    A.sel = 0U;
    to(S_PASS_CODE);
}
static void radio(bool on)
{
    if (A.pf->radio == NULL) { return; }
    if (!on) { cv_ble_allow_pairing(false); cv_ble_reset(); }
    A.radio = on ? CV_RADIO_STARTING : CV_RADIO_OFF;
    A.radio_since = now();
    A.pf->radio(on);
}
static void erase(void)
{
    cv_fsm_lock_and_wipe_ram(&A.fsm);
    bool ok = (cv_vault_wipe() == CV_VAULT_OK);
    cv_fsm_init(&A.fsm, &g_cb);
    event(ok ? CV_EVT_BOOT_OK : CV_EVT_BOOT_FAIL, 0U);
    A.pin_msg[0] = '\0';
    if (A.pf->radio != NULL) { if (A.radio != CV_RADIO_OFF) { radio(false); } (void)cv_ble_forget(); }
    enter_state();
}

/* Not during setup: the words on screen may not be written down yet. */
static bool may_switch_off(void)
{
    return A.deferred == D_NONE && (A.fsm.state != CV_STATE_ONBOARDING || A.scr == S_WELCOME || A.scr == S_DAMAGED) && A.scr != S_OFF;
}
static void switch_off(void)
{
    if (A.radio != CV_RADIO_OFF) { radio(false); }
    if (A.pending != 0U) { fail(-4, "Switched off"); }
    cv_memzero(A.pin, sizeof(A.pin));
    A.pin_len = 0U;
    A.pin_msg[0] = '\0';
    if (A.fsm.state != CV_STATE_ONBOARDING) { cv_fsm_lock_and_wipe_ram(&A.fsm); }
    to(S_OFF);
}

static void press(cv_key_t k)        /* short press */
{
    const cv_trng_hal_t *rng = A.pf->vault->trng;
    int step = (k == CV_KEY_RIGHT) ? 1 : ((k == CV_KEY_LEFT) ? -1 : 0);
    bool ok = (k == CV_KEY_OK);
    switch (A.scr) {
        case S_WELCOME:
            if (!ok) { A.sel ^= 1U; break; }
            A.restoring = (A.sel == 1U);
            A.sel = 0U;
            if (A.restoring) { to(S_COUNT); break; }
            if (!cv_fsm_setup_start(&A.fsm, CV_SETUP_MODE_BIP39_24, rng)) {
                note("Error", "The random generator failed. No wallet was made.", RED, S_WELCOME);
                break;
            }
            to(S_INTRO);
            break;
        case S_INTRO: if (ok) { A.word_idx = 0U; to(S_WORD); } break;
        case S_WORD:
            if (step < 0) { if (A.word_idx > 0U) { A.word_idx--; } break; }
            if (A.word_idx < 23U) { A.word_idx++; break; }
            A.sel = 0U;
            if (cv_fsm_setup_mark_seed_viewed(&A.fsm, rng)) { to(S_VERIFY); }
            else { note("Error", "The random generator failed.", RED, S_WELCOME); }
            break;
        case S_VERIFY: {
            if (!ok) { A.sel = (A.sel + 4U + (unsigned)step) % 4U; break; }
            bool all = false;
            uint8_t pick = (uint8_t)A.sel;
            A.sel = 0U;
            if (!cv_fsm_setup_submit_verify(&A.fsm, pick, rng, &all)) {
                A.word_idx = 0U;
                note("Not that one", "Go through your words again, then retry.", RED, S_WORD);
            } else if (all) {
                A.pin_msg[0] = '\0';
                pin_start(CV_PIN_PURPOSE_SETUP_NEW);
            }
            break;
        }
        case S_COUNT:
            if (!ok) { A.sel ^= 1U; break; }
            A.words_total = (A.sel == 0U) ? 12U : 24U;
            typing_clear();
            A.sel = 0U;
            to(S_TYPE);
            break;
        case S_TYPE: {
            if (ok) { type_ok(); break; }
            char c[26][12];
            bool w = false;
            unsigned n = choices(c, &w);
            if (n > 0U) { A.sel = (A.sel % n + n + (unsigned)step) % n; }
            break;
        }
        case S_PIN:
            if (A.wait_until > now() || A.deferred != D_NONE) { break; }
            if (changing()) { A.fsm.last_activity_ms = now(); }
            if (!ok) { A.digit = (A.digit + 10U + (unsigned)step) % 10U; break; }
            if (A.pin_len < sizeof(A.pin)) { A.pin[A.pin_len++] = (uint8_t)A.digit; A.pin_msg[0] = '\0'; new_digit(); }
            break;
        case S_HOME:
            if (!ok) { A.sel = (A.sel + 6U + (unsigned)step) % 6U; }
            else if (A.sel == 1U) { event(CV_EVT_LOCK_NOW, 0U); enter_state(); }
            else if (A.sel == 2U) { A.sel = 0U; if (A.pf->radio != NULL) { to(S_BT); } else { note("Bluetooth", "Not available here.", AMBER, S_HOME); } }
            else if (A.sel == 3U) {
                A.sel = 0U;
                if (A.fsm.hidden) { note("Already open", "Lock the device to go back to your normal wallet.", AMBER, S_HOME); }
                else { A.pass_set = 0U; A.fsm.last_activity_ms = now(); to(S_PASS); }
            }
            else if (A.sel == 4U) {
                A.sel = 0U;
                A.pin_msg[0] = '\0';
                if (A.fsm.hidden) { note("Lock first", "Lock the device, open your normal wallet, then change the PIN.", AMBER, S_HOME); }
                else { A.fsm.last_activity_ms = now(); pin_start(CV_PIN_PURPOSE_CHANGE_VERIFY); }
            }
            else if (A.sel == 5U) { to(S_ERASE); }
            break;
        case S_PASS: {
            unsigned n = pass_count(), set = 0U;
            A.fsm.last_activity_ms = now();
            if (!ok) { A.sel = (A.sel + n + (unsigned)step) % n; break; }
            char c = pass_choice(A.sel, &set);
            size_t l = strlen(A.pass);
            if (c == '\0') { A.pass_set = set; }
            else if (l < PASS_MAX) { A.pass[l] = c; A.pass[l + 1U] = '\0'; }
            A.sel = 0U;
            break;
        }
        case S_PASS_CODE: if (ok) { A.fsm.last_activity_ms = now(); to(S_HOME); } break;
        case S_BT:
            if (!ok) { A.sel = (A.sel + 3U + (unsigned)step) % 3U; break; }
            if (A.sel == 0U) { radio(A.radio == CV_RADIO_OFF || A.radio >= CV_RADIO_NO_POWER); break; }
            if (A.sel == 2U) { to(S_BT_FORGET); break; }
            cv_ble_reset();
            if (A.radio == CV_RADIO_CONNECTED) { A.pf->radio_drop(); }
            if (A.radio == CV_RADIO_OFF || A.radio >= CV_RADIO_NO_POWER) { radio(true); }
            cv_ble_allow_pairing(true);
            A.last_key = now();
            to(S_BT_PAIR);
            break;
        case S_REVIEW:
            if (step != 0) { event((step > 0) ? CV_EVT_BTN_DOWN : CV_EVT_BTN_UP, 0U); }
            break;
        case S_ADDRESS:
            if (ok) { done((const uint8_t *)A.address, strlen(A.address)); enter_state(); }
            break;
        case S_NOTE: if (ok) { A.sel = 0U; to(A.note_next); } break;
        default: break;
    }
    A.dirty = true;
}

static void hold(cv_key_t k, uint32_t ms)
{
    A.dirty = true;
    if (k == CV_KEY_RIGHT) { if (A.scr == S_OFF) { enter_state(); } else if (may_switch_off()) { switch_off(); } return; }
    if (A.scr == S_OFF) { return; }
    if (k == CV_KEY_LEFT) {
        switch (A.scr) {
            case S_INTRO: case S_COUNT: setup_abort(); break;
            case S_UPDATE: enter_state(); break;
            case S_TYPE: type_undo(); break;
            case S_PIN:
                if (A.deferred != D_NONE) { break; }
                if (A.pin_len > 0U) { A.pin[--A.pin_len] = 0U; }
                else if (changing()) { A.pin_msg[0] = '\0'; A.sel = 0U; to(S_HOME); }
                break;
            case S_PASS: {
                size_t l = strlen(A.pass);
                A.fsm.last_activity_ms = now();
                A.sel = 0U;
                if (l > 0U) { A.pass[l - 1U] = '\0'; } else { to(S_HOME); }
                break;
            }
            case S_PASS_CHECK: if (A.deferred == D_NONE) { A.sel = 0U; to(S_PASS); } break;
            case S_ERASE: case S_BT: A.sel = 0U; to(S_HOME); break;
            case S_BT_PAIR: cv_ble_allow_pairing(false); A.sel = 1U; to(S_BT); break;
            case S_BT_CODE: cv_ble_confirm(false); note("Not paired", "Try again somewhere else. Someone nearby may be interfering.", RED, S_BT); break;
            case S_BT_FORGET: A.sel = 2U; to(S_BT); break;
            case S_REVIEW: event(CV_EVT_BTN_CANCEL, 0U); note("Rejected", "Nothing was signed.", AMBER, S_HOME); break;
            case S_ADDRESS: fail(-4, "The address did not match on the device"); enter_state(); break;
            default: break;
        }
    } else if (k == CV_KEY_OK) {
        switch (A.scr) {
            case S_PIN:
                if (A.pin_len >= CV_PIN_MIN_LEN && A.wait_until <= now()) { A.deferred = D_PIN; A.defer_ticks = 0U; }
                break;
            case S_PASS: if (A.pass[0] != '\0') { A.fsm.last_activity_ms = now(); to(S_PASS_CHECK); } break;
            case S_PASS_CHECK: if (A.deferred == D_NONE) { A.deferred = D_PASS; A.defer_ticks = 0U; } break;
            case S_ERASE: case S_DAMAGED: erase(); break;
            case S_BT_CODE:
                cv_ble_confirm(true);
                A.sel = 0U;
                if (cv_ble_ready()) { note("Paired", "This app can now connect without a cable. You still approve every payment here.", GREEN, S_HOME); }
                else { note("Not paired", "The connection was lost. Try again.", RED, S_BT); }
                break;
            case S_BT_FORGET: (void)cv_ble_forget(); A.sel = 0U; to(S_BT); break;
            case S_UPDATE: cv_fsm_lock_and_wipe_ram(&A.fsm); A.pf->enter_update(); break;
            case S_WIPED: event(CV_EVT_BTN_CONFIRM_HOLD, ms); enter_state(); break;
            case S_REVIEW: {
                if (!A.fsm.all_fields_viewed || A.fsm.review_page + 1U != pages()) { break; }
                bool had = (A.pending != 0U);
                event(CV_EVT_BTN_CONFIRM_HOLD, ms);
                if (had && A.pending == 0U && A.fsm.state == CV_STATE_IDLE) { note("Signed", "Sent to the app.", GREEN, S_HOME); }
                break;
            }
            default: break;
        }
    }
}

/* ------------------------------------------------------------------- host */
static bool read_path(const uint8_t *d, size_t n, size_t *used)
{
    if (n < 1U || d[0] == 0U || d[0] > CV_MAX_DERIVATION_DEPTH || n < 1U + (4U * (size_t)d[0])) { return false; }
    A.req.path_len = d[0];
    for (size_t i = 0U; i < A.req.path_len; i++) {
        const uint8_t *q = d + 1U + (4U * i);
        A.req.path[i] = ((uint32_t)q[0] << 24) | ((uint32_t)q[1] << 16) | ((uint32_t)q[2] << 8) | q[3];
    }
    *used = 1U + (4U * A.req.path_len);
    return true;
}
static void host_address(const uint8_t *d, size_t n)
{
    size_t used = 0U;
    if (n < 4U || !read_path(d + 3, n - 3U, &used) || used != n - 3U) { fail(-1, "Bad request"); return; }
    const cv_coin_adapter_t *coin = cv_coin_find_by_id((uint16_t)(((uint16_t)d[0] << 8) | d[1]));
    /* Only this coin's own BIP-44 branch may be exported. */
    bool btc = coin != NULL && coin->parse_keyed != NULL;
    if (coin == NULL || A.req.path_len < 3U || A.req.path[0] != ((coin->purpose != 0U ? coin->purpose : 44U) | CV_BIP32_HARDENED) ||
        A.req.path[1] != (coin->slip44_coin_type | CV_BIP32_HARDENED) ||
        (coin->curve == CV_CURVE_CARDANO && A.req.path_len != 3U) ||
        (btc && (A.req.path_len != 5U || A.req.path[2] != CV_BIP32_HARDENED || A.req.path[3] > 1U || A.req.path[4] >= CV_BTC_MAX_INDEX))) {
        fail(-1, "Unsupported coin or path");
        return;
    }
    cv_hd_key_t key;
    bool ok = cv_fsm_derive(&A.fsm, coin->curve, A.req.path, A.req.path_len, &key) == CV_CRYPTO_OK &&
              coin->derive_address(&key, 44U, A.address, sizeof(A.address)) == CV_COIN_OK;
    cv_hd_key_zeroize(&key);
    if (!ok) { fail(-1, "Could not derive the address"); return; }
    A.fsm.last_activity_ms = now();
    A.coin = coin;
    begin(CV_APP_ADDRESS);
    if (d[2] != 0U) { to(S_ADDRESS); } else { done((const uint8_t *)A.address, strlen(A.address)); }
}
static void host_account(const uint8_t *d, size_t n)
{
    uint8_t out[CV_BTC_ACCOUNT_LEN];
    const cv_coin_adapter_t *coin = (n == 2U) ? cv_coin_find_by_id((uint16_t)(((uint16_t)d[0] << 8) | d[1])) : NULL;
    if (coin == NULL || coin->parse_keyed == NULL) { fail(-1, "Bad request"); return; }
    const uint32_t path[3] = { coin->purpose | CV_BIP32_HARDENED, coin->slip44_coin_type | CV_BIP32_HARDENED, CV_BIP32_HARDENED };
    cv_hd_key_t k;
    bool ok = cv_fsm_derive(&A.fsm, coin->curve, path, 3U, &k) == CV_CRYPTO_OK && cv_btc_account(&k, out) == CV_COIN_OK;
    cv_hd_key_zeroize(&k);
    if (!ok) { fail(-1, "Could not derive the account"); return; }
    begin(CV_APP_ACCOUNT);
    done(out, sizeof(out));
}
static void host_prev(const uint8_t *d, size_t n)
{
    if (n < 5U || !cv_btc_prev(d[0], ((uint32_t)d[1] << 24) | ((uint32_t)d[2] << 16) | ((uint32_t)d[3] << 8) | d[4], d + 5, n - 5U)) {
        fail(-1, "Unreadable previous transaction");
        return;
    }
    begin(CV_APP_PREV);
    done(NULL, 0U);
}
static void host_sign(const uint8_t *d, size_t n)
{
    size_t used = 0U;
    if (n < 4U || !read_path(d + 2, n - 2U, &used) || n <= 2U + used || n - 2U - used > CV_FSM_MAX_TX_BYTES) {
        fail(-1, "Bad request");
        return;
    }
    A.req.coin_id = (uint16_t)(((uint16_t)d[0] << 8) | d[1]);
    A.req.raw_tx_len = n - 2U - used;
    memcpy(A.req.raw_tx, d + 2U + used, A.req.raw_tx_len);
    cv_fsm_event_t e;
    memset(&e, 0, sizeof(e));
    e.type = CV_EVT_HOST_TX_REQUEST;
    e.now_ms = now();
    e.data.tx_req = &A.req;
    begin(CV_APP_SIGN);                /* on_err answers if the parse fails */
    cv_fsm_handle_event(&A.fsm, &e);
    if (A.fsm.state == CV_STATE_REVIEW_TX) { to(S_REVIEW); }
    else if (A.pending != 0U) { fail(-1, "Refused"); }
}
static void host_message(const cv_wire_msg_t *m)
{
    if (A.scr == S_OFF) { refuse(-7, "The device is switched off. Hold its right button to start it"); return; }
    bool unlocked = (A.fsm.state == CV_STATE_IDLE || A.fsm.state == CV_STATE_REVIEW_TX) && A.fsm.seed_loaded;
    /* Between two wallets: reported as locked, so that the app forgets the addresses of the first. */
    bool choosing = on_pass(A.scr) || A.scr == S_PASS_CODE || changing();
    if (m->cmd_id == CV_APP_PING) {
        uint8_t r[15] = { CV_APP_PROTO };
        r[1] = (uint8_t)((A.pf->simulated ? 1U : 0U) | (cv_vault_is_provisioned() ? 2U : 0U) |
                         ((unlocked && !choosing) ? 4U : 0U) | (A.pending != 0U ? 8U : 0U));
        r[2] = (uint8_t)A.fsm.state;
        r[3] = CV_VERSION_MAJOR; r[4] = CV_VERSION_MINOR; r[5] = CV_VERSION_PATCH;
        (void)A.pf->vault->get_device_uid(r + 6);
        reply(CV_APP_PING | 0x8000U, r, 14U);
        return;
    }
    if (m->cmd_id == CV_APP_CANCEL) {
        /* Only the app that asked may take its request back. */
        if (A.pending != 0U && A.owner != A.link) { refuse(-5, "The device is busy"); return; }
        if (A.scr == S_REVIEW) { event(CV_EVT_BTN_CANCEL, 0U); enter_state(); }
        else if (A.scr == S_ADDRESS) { fail(-4, "Cancelled"); enter_state(); }
        reply(CV_APP_CANCEL | 0x8000U, NULL, 0U);
        return;
    }
    if (m->cmd_id == CV_APP_LOCK) {
        if (unlocked) {
            if (A.pending != 0U) { fail(-4, "Locked"); }
            event(CV_EVT_LOCK_NOW, 0U);
            enter_state();
        }
        reply(CV_APP_LOCK | 0x8000U, NULL, 0U);
        return;
    }
    if (A.link && (m->cmd_id == CV_APP_UPDATE || m->cmd_id == CV_APP_CERTIFY || (m->cmd_id == CV_APP_CERTPART && m->payload_len != 1U))) { refuse(-1, "Use the USB cable for this"); return; }
    if (m->cmd_id == CV_APP_UPDATE) {
        if (A.pf->enter_update == NULL) { refuse(-1, "This device cannot be updated"); return; }
        bool ok = A.pending == 0U && A.deferred == D_NONE &&
                  (A.scr == S_HOME || A.scr == S_WELCOME || (A.scr == S_PIN && A.fsm.state == CV_STATE_LOCKED));
        if (!ok) { refuse(-5, "The device is busy"); return; }
        cv_memzero(A.pin, sizeof(A.pin));
        A.pin_len = 0U;
        A.last_key = now();
        to(S_UPDATE);
        reply(CV_APP_UPDATE | 0x8000U, NULL, 0U);
        return;
    }
    if (m->cmd_id == CV_APP_IDENTITY || m->cmd_id == CV_APP_CERTIFY) {
        uint8_t out[CV_IDENTITY_MAX];
        size_t n = 0U;
        bool ask = m->cmd_id == CV_APP_IDENTITY;
        if ((ask ? (void *)A.pf->identity : (void *)A.pf->certify) == NULL) { refuse(-6, "This device has no identity"); return; }
        if (A.pending != 0U || A.deferred != D_NONE) { refuse(-5, "The device is busy"); return; }
        if (m->payload_len != (ask ? 32U : 64U)) { refuse(-1, "Bad request"); return; }
        int rc = ask ? A.pf->identity(m->payload, out, &n) : A.pf->certify(m->payload);
        if (rc != 0) { refuse(-6, ask ? "The security chip did not answer" : "Certificate refused"); return; }
        reply((uint16_t)(m->cmd_id | 0x8000U), out, n);
        A.dirty = true;                                /* the first screen may show a notice about it */
        return;
    }
    if (m->cmd_id == CV_APP_CERTPART) {
        if (A.pf->cert == NULL || A.pf->cert_write == NULL) { refuse(-6, "This device has no identity"); return; }
        if (A.pending != 0U || A.deferred != D_NONE) { refuse(-5, "The device is busy"); return; }
        uint32_t at = (m->payload_len > 0U) ? m->payload[0] * CV_CERT_PART : CV_CERT_SLH;
        size_t n = (at < CV_CERT_SLH) ? CV_CERT_SLH - at : 0U;
        if (n > CV_CERT_PART) { n = CV_CERT_PART; }
        if (n == 0U || (m->payload_len != 1U && m->payload_len != n + 1U)) { refuse(-1, "Bad request"); return; }
        if (m->payload_len == 1U) {
            reply(CV_APP_CERTPART | 0x8000U, A.pf->cert + at, n);
        } else {
            if (A.pf->cert_write(at, m->payload + 1, n) != 0) { refuse(-6, "Certificate refused"); return; }
            reply(CV_APP_CERTPART | 0x8000U, NULL, 0U);
        }
        return;
    }
    if (m->cmd_id != CV_APP_ADDRESS && m->cmd_id != CV_APP_SIGN && m->cmd_id != CV_APP_ACCOUNT && m->cmd_id != CV_APP_PREV) { refuse(-1, "Unknown command"); return; }
    if (A.fsm.state != CV_STATE_IDLE || !A.fsm.seed_loaded || A.scr == S_ERASE || A.scr == S_UPDATE || A.scr == S_ADDRESS || choosing ||
        (A.scr > S_BT && A.scr <= S_BT_FORGET)) {
        refuse(-5, unlocked ? "The device is busy" : "Unlock the device first");
        return;
    }
    if (A.pending != 0U) { refuse(-5, "The device is busy"); return; }
    if (m->cmd_id == CV_APP_ADDRESS) { host_address(m->payload, m->payload_len); }
    else if (m->cmd_id == CV_APP_ACCOUNT) { host_account(m->payload, m->payload_len); }
    else if (m->cmd_id == CV_APP_PREV) { host_prev(m->payload, m->payload_len); }
    else { host_sign(m->payload, m->payload_len); }
}

static void on_radio_message(const cv_wire_msg_t *m) { A.link = true; host_message(m); A.link = false; }
static void on_code(const char six[7])
{
    if (A.scr != S_BT_PAIR) { cv_ble_confirm(false); return; }
    memcpy(A.code, six, sizeof(A.code));
    A.last_key = now();
    to(S_BT_CODE);
}
/* -------------------------------------------------------------------- api */
bool cv_app_init(const cv_app_platform_t *p)
{
    memset(&A, 0, sizeof(A));
    A.pf = p;
    bool ok = cv_vault_init(p->vault) == CV_VAULT_OK && cv_coin_registry_init() == CV_COIN_OK;
    if (ok && p->radio != NULL) {
        static cv_ble_io_t io;
        io = (cv_ble_io_t){ p->radio_send, p->radio_drop, p->pairs_load, p->pairs_save, on_radio_message, on_code, g_packets };
        if (cv_ble_init(&io) != 0) { ok = false; }
    }
    cv_fsm_init(&A.fsm, &g_cb);
    event(ok ? CV_EVT_BOOT_OK : CV_EVT_BOOT_FAIL, 0U);
    enter_state();
    if (ok && p->alarm != NULL) { note("Alarm", p->alarm, RED, A.scr); }
    return ok;
}
void cv_app_key(cv_key_t key, bool down)
{
    if ((unsigned)key > 2U || down == A.down[key]) { return; }
    A.down[key] = down;
    A.last_key = now();
    if (down) { A.down_ms[key] = (uint32_t)now(); A.fired[key] = false; return; }
    if (!A.fired[key] && A.scr != S_OFF) { press(key); }
    A.dirty = true;
}
void cv_app_tick(void)
{
    if (A.fsm.state == CV_STATE_ONBOARDING && A.scr != S_WELCOME && A.scr != S_DAMAGED &&
        now() - A.last_key > SETUP_TIMEOUT_MS) {
        setup_abort();
        note("Setup stopped", "No button was pressed for 15 minutes. The words were discarded.", AMBER, S_WELCOME);
    }
    if ((A.scr == S_BT_PAIR || A.scr == S_BT_CODE) && now() - A.last_key > CV_REVIEW_TIMEOUT_MS) { cv_ble_allow_pairing(false); A.sel = 0U; to(S_BT); }
    if (A.radio == CV_RADIO_VISIBLE && A.scr != S_BT_PAIR && now() - A.radio_since > RADIO_IDLE_MS) { radio(false); A.dirty = true; }
    if (A.scr == S_UPDATE && now() - A.last_key > CV_REVIEW_TIMEOUT_MS) { enter_state(); }
    cv_wallet_state_t before = A.fsm.state;
    event(CV_EVT_TICK, 0U);
    if (A.fsm.state != before) { cv_ble_allow_pairing(false); if (A.pending != 0U) { fail(-2, "Timed out"); } enter_state(); }
    if (A.scr == S_ADDRESS && now() - A.fsm.last_activity_ms > CV_REVIEW_TIMEOUT_MS) { fail(-2, "Timed out"); enter_state(); }
    for (unsigned k = 0U; k < 3U; k++) {
        uint32_t need = (k == CV_KEY_OK) ? CV_BTN_CONFIRM_HOLD_MS : ((k == CV_KEY_RIGHT) ? OFF_HOLD_MS : BACK_HOLD_MS), held = (uint32_t)now() - A.down_ms[k];
        if (A.down[k] && !A.fired[k]) {
            if (k == CV_KEY_OK && A.scr == S_REVIEW) { A.dirty = true; }
            if (held >= need) { A.fired[k] = true; hold((cv_key_t)k, held); }
        }
    }
    if (A.scr == S_PIN && A.wait_until != 0U) {
        uint64_t n = now();
        uint32_t s = (A.wait_until > n) ? (uint32_t)((A.wait_until - n + 999U) / 1000U) : 0U;
        if (s != A.wait_shown) { A.wait_shown = s; A.dirty = true; }
    }
    if (A.deferred == D_PIN && ++A.defer_ticks > 2U) { A.deferred = D_NONE; pin_submit(); }
    if (A.deferred == D_PASS && ++A.defer_ticks > 2U) { A.deferred = D_NONE; pass_open(); }
}
void cv_app_radio_rx(const uint8_t pkt[64]) { if (A.scr != S_OFF && A.radio != CV_RADIO_OFF) { cv_ble_rx(pkt, now()); } }
void cv_app_radio_event(cv_radio_t s)
{
    if (A.radio == CV_RADIO_OFF || A.radio == s) { return; }
    if (A.radio == CV_RADIO_CONNECTED) {                /* the app is gone: so is what it asked for */
        cv_ble_reset();
        if (A.pending != 0U && A.owner) { A.pending = 0U; if (A.scr == S_REVIEW) { event(CV_EVT_BTN_CANCEL, 0U); } enter_state(); }
        if (A.scr == S_BT_CODE) { note("Not paired", "The connection was lost. Try again.", RED, S_BT); }
    }
    A.radio = s;
    A.radio_since = now();
    if (s >= CV_RADIO_NO_POWER && A.scr == S_BT_PAIR) { cv_ble_allow_pairing(false); A.sel = 0U; to(S_BT); }
    if (A.scr == S_BT || A.scr == S_BT_PAIR || A.scr == S_HOME) { A.dirty = true; }
}
bool cv_app_radio_on(void) { return A.radio != CV_RADIO_OFF && A.radio < CV_RADIO_NO_POWER; }
void cv_app_rx(const uint8_t pkt[64])
{
    cv_wire_msg_t m;
    cv_wire_err_t rc = cv_wire_reasm_feed(&A.rx, pkt, CV_WIRE_PKT_SIZE, now(), &m);
    if (rc == CV_WIRE_OK) { host_message(&m); }
    else if (rc != CV_WIRE_MORE) { refuse(-1, "Bad packet"); }
}
bool cv_app_is_off(void) { return A.scr == S_OFF; }
bool cv_app_can_sleep(void)
{
    if (A.scr == S_OFF) { return !A.down[0] && !A.down[1] && !A.down[2]; }
    if (A.pending != 0U || A.deferred != D_NONE || A.down[0] || A.down[1] || A.down[2]) { return false; }
    return A.scr == S_WELCOME || A.scr == S_WIPED || A.scr == S_HALT || A.scr == S_DAMAGED ||
           (A.scr == S_NOTE && A.fsm.state == CV_STATE_LOCKED) ||
           (A.scr == S_PIN && A.fsm.state == CV_STATE_LOCKED && A.pin_len == 0U && A.wait_until <= now());
}
const uint16_t *cv_app_framebuffer(void) { return cv_fb; }
bool cv_app_take_dirty(void)
{
    bool d = A.dirty;
    if (d) { A.dirty = false; draw(); }
    return d;
}
