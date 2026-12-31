/* libFuzzer: everything an attacker's computer can send to the unlocked device. */
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "../core/app/cv_app.c"
#include "../core/app/cv_ble.c"   /* to unlock it and to see its state */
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
static const cv_vault_hal_t H = { d1, d1, cr, ci, w, uid, up, &R, ld, sv, er, NULL, NULL };
/* A signature may leave only after every page was seen and OK was held. */
static unsigned g_signed;
static void tx(const uint8_t p[64])
{
    if (p[3] == 0U && p[6] == 0x80U && p[7] == 0x20U) { g_signed++; if (A.fsm.state != CV_STATE_SIGNING || !A.fsm.all_fields_viewed) { abort(); } }
}
static void upd(void) { }
static void r_on(bool o) { (void)o; }
static unsigned g_air;
/* By radio, before a channel is open, only the three opening answers may leave. */
static void r_tx(const uint8_t p[64]) { g_air++; if (p[3] == 0U && !(p[6] == 0x80U && p[7] >= 0x70U && p[7] <= 0x73U)) { abort(); } if (p[3] == 0U && p[7] == 0x73U && B.stage != OPEN) { abort(); } }
static void r_drop(void) { }
static int r_ld(void *o, size_t n) { (void)o; (void)n; return 1; }
static int r_sv(const void *o, size_t n) { (void)o; (void)n; return 0; }
static int ident(const uint8_t n[32], uint8_t o[CV_IDENTITY_MAX], size_t *l) { memcpy(o, n, 32U); *l = 200U; return 0; }
static int cert(const uint8_t c[64]) { return c[0]; }
static const uint8_t g_cert[CV_CERT_SLH];
static int cwr(uint32_t a, const uint8_t *i, size_t n) { if (a + n > CV_CERT_SLH) { abort(); } return i[0] & i[n - 1U] & 1; }
static const cv_app_platform_t P = { .vault = &H, .send_packet = tx, .enter_update = upd, .radio = r_on, .radio_send = r_tx, .radio_drop = r_drop, .pairs_load = r_ld, .pairs_save = r_sv, .identity = ident, .certify = cert, .cert = g_cert, .cert_write = cwr };
static void key(cv_key_t k, unsigned ms) { cv_app_key(k, true); g_t += ms; cv_app_tick(); cv_app_key(k, false); g_t += 50U; for (int i = 0; i < 5; i++) { cv_app_tick(); } }
int LLVMFuzzerInitialize(int *a, char ***b) { (void)a; (void)b; (void)sodium_init(); (void)cv_coin_registry_init(); return 0; }
void fuzz_report(void) { printf("%u signatures made, %u radio packets answered\n", g_signed, g_air); }
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    if (n < 2U) { return 0; }
    uint8_t mode = d[0]; d++; n--;
    cv_clear_sign_summary_t s;
    const cv_coin_adapter_t *c = cv_coin_find_by_id((uint16_t)(1U + (mode % 24U)));
    if (mode < 192U && c != NULL && c->parse_keyed != NULL) {
        /* first bytes: a previous transaction; the rest: a payment that spends it */
        static cv_hd_key_t acct; static const cv_coin_adapter_t *have;
        const uint32_t path[3] = { (uint32_t)c->purpose | CV_BIP32_HARDENED, CV_BIP32_HARDENED, CV_BIP32_HARDENED };
        if (have != c) { uint8_t sd[64]; memset(sd, 7, 64); have = (cv_hd_derive_path(sd, CV_CURVE_SECP256K1, path, 3U, &acct) == CV_CRYPTO_OK) ? c : NULL; }
        size_t k = (n > 2U) ? (size_t)d[0] * 4U : 0U;
        if (k + 1U > n) { return 0; }
        bool ok = cv_btc_prev(7U, 0U, d + 1, k);
        uint8_t t[2300];
        size_t m = n - 1U - k;
        memcpy(t, d + 1U + k, m);
        if (ok && (mode & 64U) != 0U && m > 34U) { uint8_t h[32]; crypto_hash_sha256(h, d + 1, k); crypto_hash_sha256(h, h, 32U); memcpy(t + 2, h, 32U); }
        if (c->parse_keyed(&acct, t, m, &s) == CV_COIN_OK && (s.recipient[0] == '\0' || s.amount[0] == '\0' || s.fee[0] == '\0' || (s.warning_flags & CV_WARN_BLIND_SIGN_BLOCKED) != 0U)) { abort(); }
        return 0;
    }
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
        A.fsm.state = CV_STATE_IDLE; A.fsm.seed_loaded = true; cv_secret_t sec; memset(&sec, 0, sizeof(sec)); memset(sec.seed, 7, 64U); if (!cv_session_seal(&A.fsm.session, &sec)) { abort(); } A.fsm.last_activity_ms = g_t; enter_state();
    }
    if (mode >= 248U) {                                /* by radio, sometimes with pairing open */
        uint8_t p[64]; static uint8_t pk[64U * 64U]; size_t cnt = 0U;
        A.radio = CV_RADIO_CONNECTED;
        cv_ble_allow_pairing((mode & 1U) != 0U);
        if (n >= 1U && cv_wire_encode_packets((uint16_t)(0x70U + (d[0] % 4U)), 0U, d + 1, (uint16_t)((n - 1U > CV_WIRE_MAX_PAYLOAD_LEN) ? CV_WIRE_MAX_PAYLOAD_LEN : n - 1U), pk, 64U, &cnt) == CV_WIRE_OK) { for (size_t i = 0U; i < cnt; i++) { cv_app_radio_rx(pk + (64U * i)); } }
        memset(p, 0, 64); memcpy(p, d, (n < 64U) ? n : 64U); cv_app_radio_rx(p);
        (void)cv_app_take_dirty();
        return 0;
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
