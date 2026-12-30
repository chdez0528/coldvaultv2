/* libFuzzer: everything an attacker's computer can send to the unlocked device. */
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "../core/app/cv_app.c"   /* to unlock it and to see its state */
#include "cv_entropy_bip39.h"
#include "mbedtls/md.h"
static uint64_t g_t = 1000U; static uint32_t g_c; static cv_vault_record_t g_r; static bool g_have;
int cv_platform_random(uint8_t *o, size_t n) { randombytes_buf(o, n); return 0; }
void random_buffer(uint8_t *o, size_t n) { randombytes_buf(o, n); }
static int rng(uint8_t *o, size_t n) { randombytes_buf(o, n); return 0; }
static int d1(const uint8_t *k, size_t n, uint8_t o[32]) { return crypto_hash_sha256(o, k, n); }
static int cr(uint32_t *v) { *v = g_c; return 0; }
static int ci(uint32_t *v) { *v = ++g_c; return 0; }
static int w(void) { return 0; }
static int uid(uint8_t o[8]) { memset(o, 7, 8); return 0; }
static uint64_t up(void) { return g_t; }
static int ld(void *o, size_t *n) { if (!g_have) { return 1; } memcpy(o, &g_r, *n); return 0; }
static int sv(const void *o, size_t n) { memcpy(&g_r, o, n); g_have = true; return 0; }
static int er(void) { g_have = false; return 0; }
static const cv_trng_hal_t R = { rng, rng };
static const cv_vault_hal_t H = { d1, d1, cr, ci, w, uid, up, &R, ld, sv, er, NULL };
/* A signature may leave only after every page was seen and OK was held. */
static unsigned g_signed;
static void tx(const uint8_t p[64])
{
    if (p[3] == 0U && p[6] == 0x80U && p[7] == 0x20U) { g_signed++; if (A.fsm.state != CV_STATE_SIGNING || !A.fsm.all_fields_viewed) { abort(); } }
}
static void upd(void) { }
static const cv_app_platform_t P = { &H, tx, false, NULL, upd };
static void key(cv_key_t k, unsigned ms) { cv_app_key(k, true); g_t += ms; cv_app_tick(); cv_app_key(k, false); g_t += 50U; for (int i = 0; i < 5; i++) { cv_app_tick(); } }
int LLVMFuzzerInitialize(int *a, char ***b) { (void)a; (void)b; (void)sodium_init(); (void)cv_coin_registry_init(); return 0; }
void fuzz_report(void) { printf("%u signatures made\n", g_signed); }
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    if (n < 2U) { return 0; }
    uint8_t mode = d[0]; d++; n--;
    cv_clear_sign_summary_t s;
    const cv_coin_adapter_t *c = cv_coin_find_by_id((uint16_t)(1U + (mode % 3U)));
    if (mode < 192U) {
        /* a parsed transaction must be fully described and never be marked blind */
        if (c != NULL && c->parse_tx(d, n, &s) == CV_COIN_OK) {
            if (s.recipient[0] == '\0' || s.amount[0] == '\0' || s.network[0] == '\0' || s.fee[0] == '\0' ||
                (s.warning_flags & CV_WARN_BLIND_SIGN_BLOCKED) != 0U || strnlen(s.amount, sizeof(s.amount)) == sizeof(s.amount) ||
                strnlen(s.recipient, sizeof(s.recipient)) == sizeof(s.recipient)) { abort(); }
        }
        return 0;
    }
    /* raw packets and well-framed messages into the running app, with key presses in between */
    static bool up_;
    if (!up_) { up_ = true; (void)cv_app_init(&P); }
    if (A.fsm.state != CV_STATE_IDLE && A.fsm.state != CV_STATE_REVIEW_TX) {
        A.fsm.state = CV_STATE_IDLE; A.fsm.seed_loaded = true; memset(A.fsm.session_seed, 7, 64U); A.fsm.last_activity_ms = g_t; enter_state();
    }
    if (mode < 224U) { uint8_t p[64]; while (n > 0U) { size_t k = n < 64U ? n : 64U; memset(p, 0, 64); memcpy(p, d, k); if (mode & 1U) { p[0] = 0xC0U; p[1] = 0x1DU; } cv_app_rx(p); d += k; n -= k; } }
    else if (n >= 2U && n - 2U <= CV_WIRE_MAX_PAYLOAD_LEN) {
        static uint8_t pk[64U * 64U]; size_t cnt = 0U;
        if (cv_wire_encode_packets((uint16_t)(d[0] % 2U ? d[1] : 0x20U), 0U, d + 2, (uint16_t)(n - 2U), pk, 64U, &cnt) == CV_WIRE_OK) { for (size_t i = 0U; i < cnt; i++) { cv_app_rx(pk + (64U * i)); } }
    }
    (void)cv_app_take_dirty();
    if (mode & 16U) { for (int i = 0; i < 6; i++) { key(CV_KEY_RIGHT, 40U); } key(CV_KEY_OK, 1600U); key(CV_KEY_OK, 40U); }
    else { key((cv_key_t)(mode % 3U), (mode & 8U) ? 1600U : 40U); }
    (void)cv_app_take_dirty();
    return 0;
}
