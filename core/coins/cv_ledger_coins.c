/*
 * XRP, Stellar, Tron and tokens on Solana. The computer sends only the facts of
 * a payment; the device writes the payment itself, so nothing can hide in it.
 * Numbers in requests are little-endian.
 */
#include "cv_coins_more.h"
#include <stdio.h>
#include <string.h>
#include "mbedtls/sha512.h"

#define NET(s, name, unit) do { snprintf((s)->network, sizeof((s)->network), "%s", (name)); snprintf((s)->token_symbol, sizeof((s)->token_symbol), "%s", (unit)); } while (0)
#define FEE(s, v, dec, unit, high) do { if (!cv_amount((v), (dec), (unit), (s)->fee, sizeof((s)->fee))) { return false; } if ((v) > (high)) { (s)->warning_flags |= CV_WARN_HIGH_FEE; } } while (0)

/* --------------------------------------------------------------------- XRP
 * u8 has tag, 20 destination, u32 tag, u64 drops, u64 fee, u32 sequence, u32 last ledger */
static const char XRP58[] = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
static bool xrp_text(const uint8_t id[20], char *o, size_t n) { static const uint8_t v[1] = { 0U }; return cv_base58check(XRP58, v, 1U, id, 20U, o, n); }
static bool xrp_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t p[33], h[20]; return cv_secp_pub(k, p, NULL) && cv_hash160(p, 33U, h) && xrp_text(h, o, n); }
static bool xrp_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    uint8_t own[20], h[64];
    uint64_t has = cv_rd_le(r, 1U);
    const uint8_t *to = cv_rd(r, 20U);
    uint64_t tag = cv_rd_le(r, 4U), drops = cv_rd_le(r, 8U), fee = cv_rd_le(r, 8U), seq = cv_rd_le(r, 4U), last = cv_rd_le(r, 4U);
    if (r->bad || has > 1U || (has == 0U && tag != 0U) || drops == 0U || drops > 100000000000000000ULL || fee > 100000000000000000ULL || last == 0U || !cv_hash160(pub, 33U, own)) { return false; }
    static const uint8_t head[8] = { 0x53U, 0x54U, 0x58U, 0U, 0x12U, 0U, 0U, 0x22U };
    cv_w(w, head, 8U); cv_w_be(w, 0x80000000U, 4U);
    cv_w8(w, 0x24U); cv_w_be(w, seq, 4U);
    if (has == 1U) { cv_w8(w, 0x2EU); cv_w_be(w, tag, 4U); }
    cv_w8(w, 0x20U); cv_w8(w, 0x1BU); cv_w_be(w, last, 4U);
    cv_w8(w, 0x61U); cv_w_be(w, drops | 0x4000000000000000ULL, 8U);
    cv_w8(w, 0x68U); cv_w_be(w, fee | 0x4000000000000000ULL, 8U);
    cv_w8(w, 0x73U); cv_w8(w, 33U); cv_w(w, pub, 33U);
    cv_w8(w, 0x81U); cv_w8(w, 20U); cv_w(w, own, 20U);
    cv_w8(w, 0x83U); cv_w8(w, 20U); cv_w(w, to, 20U);
    if (w->bad || mbedtls_sha512(w->p, w->n, h, 0) != 0) { return false; }
    memcpy(m->hash, h, 32U); m->d = m->hash; m->n = 32U;
    NET(s, "XRP Ledger", "XRP");
    FEE(s, fee, 6U, "XRP", 1000000U);
    char t[24];
    int n = snprintf(t, sizeof(t), "%lu", (unsigned long)tag);
    return (has == 1U ? cv_line(s, "Destination tag: ", t, (size_t)n) : cv_line(s, "No destination tag. Exchanges need one.", "", 0U)) &&
           xrp_text(to, s->recipient, sizeof(s->recipient)) && cv_amount(drops, 6U, "XRP", s->amount, sizeof(s->amount));
}
CV_BUILT_COIN(cv_xrp_adapter, CV_COIN_ID_XRP, 144U, CV_CURVE_SECP256K1, "XRP", "XRP Ledger", xrp_build, xrp_addr);

/* ----------------------------------------------------------------- Stellar
 * u8 test network, u8 opens a new account, 32 destination, u64 stroops, u32 fee, u64 sequence,
 * u64 valid until, u8 memo kind (0 none, 1 text, 2 number), then u8 length + text or u64 */
static bool xlm_text(const uint8_t k[32], char *o, size_t n)
{
    uint8_t b[35];
    b[0] = 6U << 3;
    memcpy(b + 1, k, 32U);
    uint16_t c = cv_crc16(b, 33U);
    b[33] = (uint8_t)c; b[34] = (uint8_t)(c >> 8);
    return cv_base32("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", b, 35U, o, n);
}
static bool xlm_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t p[32]; return cv_ed_pub(k, p) && xlm_text(p, o, n); }
static bool xlm_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    static const char *const pass[2] = { "Public Global Stellar Network ; September 2015", "Test SDF Network ; September 2015" };
    static const uint8_t zero[4] = { 0U };
    uint64_t test = cv_rd_le(r, 1U), open = cv_rd_le(r, 1U);
    const uint8_t *to = cv_rd(r, 32U);
    uint64_t v = cv_rd_le(r, 8U), fee = cv_rd_le(r, 4U), seq = cv_rd_le(r, 8U), until = cv_rd_le(r, 8U), kind = cv_rd_le(r, 1U), len = 0U, num = 0U;
    const uint8_t *text = zero;
    if (kind == 1U) { len = cv_rd_le(r, 1U); if (len == 0U || len > 28U) { return false; } text = cv_rd(r, (size_t)len); }
    if (kind == 2U) { num = cv_rd_le(r, 8U); }
    if (r->bad || test > 1U || open > 1U || kind > 2U || v == 0U || v > INT64_MAX || seq > INT64_MAX || until == 0U) { return false; }
    cv_w_be(w, 2U, 4U);                                /* the envelope type is part of what is signed */
    cv_w_be(w, 0U, 4U); cv_w(w, pub, 32U); cv_w_be(w, fee, 4U); cv_w_be(w, seq, 8U);
    cv_w_be(w, 1U, 4U); cv_w_be(w, 0U, 8U); cv_w_be(w, until, 8U);
    cv_w_be(w, kind, 4U);
    if (kind == 1U) { cv_w_be(w, len, 4U); cv_w(w, text, (size_t)len); cv_w(w, zero, (size_t)((4U - (len % 4U)) % 4U)); }
    if (kind == 2U) { cv_w_be(w, num, 8U); }
    cv_w_be(w, 1U, 4U); cv_w_be(w, 0U, 4U);            /* one operation, from our own account */
    cv_w_be(w, (open == 1U) ? 0U : 1U, 4U); cv_w_be(w, 0U, 4U); cv_w(w, to, 32U);
    if (open == 0U) { cv_w_be(w, 0U, 4U); }            /* native coin */
    cv_w_be(w, v, 8U); cv_w_be(w, 0U, 4U);
    mbedtls_sha256_context c;
    uint8_t net[32];
    mbedtls_sha256_init(&c);
    bool ok = !w->bad && cv_sha256(pass[test], strlen(pass[test]), net) && mbedtls_sha256_starts(&c, 0) == 0 && mbedtls_sha256_update(&c, net, 32U) == 0 &&
              mbedtls_sha256_update(&c, w->p, w->n) == 0 && mbedtls_sha256_finish(&c, m->hash) == 0;
    mbedtls_sha256_free(&c);
    m->d = m->hash; m->n = 32U;
    NET(s, (test == 1U) ? "Stellar (test)" : "Stellar", "XLM");
    FEE(s, fee, 7U, "XLM", 10000000U);
    char t[24];
    int n = snprintf(t, sizeof(t), "%llu", (unsigned long long)num);
    ok = ok && ((kind == 0U) ? cv_line(s, "No memo. Exchanges need one.", "", 0U) : ((kind == 1U) ? cv_line(s, "Memo: ", text, (size_t)len) : cv_line(s, "Memo number: ", t, (size_t)n)));
    if (open == 1U) { ok = ok && cv_line(s, "Opens a new account", "", 0U); }
    return ok && xlm_text(to, s->recipient, sizeof(s->recipient)) && cv_amount(v, 7U, "XLM", s->amount, sizeof(s->amount));
}
CV_BUILT_COIN(cv_xlm_adapter, CV_COIN_ID_XLM, 148U, CV_CURVE_ED25519, "XLM", "Stellar", xlm_build, xlm_addr);

/* -------------------------------------------------------------------- Tron
 * 2 block bytes, 8 block hash, u64 expires ms, u64 time ms, u64 fee limit, u8 token, 20 destination,
 * then u64 sun, or 20 contract and 32 amount (big-endian) */
static bool trx_text(const uint8_t a[20], char *o, size_t n) { static const uint8_t v[1] = { 0x41U }; return cv_base58check(cv_b58_btc, v, 1U, a, 20U, o, n); }
static bool trx_id(const cv_hd_key_t *k, uint8_t out[20]) { uint8_t p[33], f[65], h[32]; if (!cv_secp_pub(k, p, f)) { return false; } cv_keccak256(f + 1, 64U, h); memcpy(out, h + 12, 20U); return true; }
static bool trx_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t a[20]; return trx_id(k, a) && trx_text(a, o, n); }
static bool trx_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    uint8_t in[160], any[240], con[260], a[21], f[65], h[32], data[68];
    const uint8_t *ref = cv_rd(r, 2U), *hash = cv_rd(r, 8U);
    uint64_t until = cv_rd_le(r, 8U), at = cv_rd_le(r, 8U), limit = cv_rd_le(r, 8U), token = cv_rd_le(r, 1U);
    const uint8_t *to = cv_rd(r, 20U), *contract = NULL, *amount = NULL;
    uint64_t sun = 0U;
    if (token == 1U) { contract = cv_rd(r, 20U); amount = cv_rd(r, 32U); } else { sun = cv_rd_le(r, 8U); }
    if (r->bad || token > 1U || sun > INT64_MAX || (token == 0U && (sun == 0U || limit != 0U)) || limit > INT64_MAX) { return false; }
    a[0] = 0x41U;
    memset(a + 1, 0, 20U);
    if (pub[0] != 0U) { if (!cv_secp_expand(pub, f)) { return false; } cv_keccak256(f + 1, 64U, h); memcpy(a + 1, h + 12, 20U); }
    cv_w_t v = { in, 0U, sizeof(in), false }, y = { any, 0U, sizeof(any), false }, c = { con, 0U, sizeof(con), false };
    cv_w_pb(&v, 1U, a, 21U);
    if (token == 1U) {
        a[0] = 0x41U; memcpy(a + 1, contract, 20U); cv_w_pb(&v, 2U, a, 21U);
        memset(data, 0, sizeof(data));
        data[0] = 0xA9U; data[1] = 0x05U; data[2] = 0x9CU; data[3] = 0xBBU;
        memcpy(data + 16, to, 20U); memcpy(data + 36, amount, 32U);
        cv_w_pb(&v, 4U, data, sizeof(data));
    } else { a[0] = 0x41U; memcpy(a + 1, to, 20U); cv_w_pb(&v, 2U, a, 21U); cv_w_pbv(&v, 3U, sun); }
    const char *type = (token == 1U) ? "type.googleapis.com/protocol.TriggerSmartContract" : "type.googleapis.com/protocol.TransferContract";
    cv_w_pb(&y, 1U, type, strlen(type)); cv_w_pb(&y, 2U, in, v.n);
    cv_w_pbv(&c, 1U, (token == 1U) ? 31U : 1U); cv_w_pb(&c, 2U, any, y.n);
    cv_w_pb(w, 1U, ref, 2U); cv_w_pb(w, 4U, hash, 8U); cv_w_pbv(w, 8U, until); cv_w_pb(w, 11U, con, c.n); cv_w_pbv(w, 14U, at); cv_w_pbv(w, 18U, limit);
    if (w->bad || v.bad || y.bad || c.bad || !cv_sha256(w->p, w->n, m->hash)) { return false; }
    m->d = m->hash; m->n = 32U;
    NET(s, "Tron", "TRX");
    if (!trx_text(to, s->recipient, sizeof(s->recipient))) { return false; }
    if (token == 0U) {
        snprintf(s->fee, sizeof(s->fee), "Set by the network, usually under 2 TRX");
        return cv_amount(sun, 6U, "TRX", s->amount, sizeof(s->amount));
    }
    FEE(s, limit, 6U, "TRX at most", 100000000U);
    return cv_token_amount(CV_TOKNET_TRON, contract, 20U, amount, s) ;
}
CV_BUILT_COIN(cv_trx_adapter, CV_COIN_ID_TRX, 195U, CV_CURVE_SECP256K1, "TRX", "Tron", trx_build, trx_addr);

/* ----------------------------------------------------------- Solana tokens
 * u8 token program (0 original, 1 Token-2022), u8 recipient has no token account yet, 32 recipient wallet,
 * 32 mint, u64 amount, u8 decimals, 32 recent block hash.
 * The recipient's token account is worked out here from the wallet that is shown. The network
 * refuses the payment if the decimals are not the token's own. */
static const uint8_t TOKEN[2][32] = {
    { 0x06,0xdd,0xf6,0xe1,0xd7,0x65,0xa1,0x93,0xd9,0xcb,0xe1,0x46,0xce,0xeb,0x79,0xac,0x1c,0xb4,0x85,0xed,0x5f,0x5b,0x37,0x91,0x3a,0x8c,0xf5,0x85,0x7e,0xff,0x00,0xa9 },
    { 0x06,0xdd,0xf6,0xe1,0xee,0x75,0x8f,0xde,0x18,0x42,0x5d,0xbc,0xe4,0x6c,0xcd,0xda,0xb6,0x1a,0xfc,0x4d,0x83,0xb9,0x0d,0x27,0xfe,0xbd,0xf9,0x28,0xd8,0xa1,0x8b,0xfc } };
static const uint8_t ATA[32] = { 0x8c,0x97,0x25,0x8f,0x4e,0x24,0x89,0xf1,0xbb,0x3d,0x10,0x29,0x14,0x8e,0x0d,0x83,0x0b,0x5a,0x13,0x99,0xda,0xff,0x10,0x84,0x04,0x8e,0x7b,0xd8,0xdb,0xe9,0xf8,0x59 };
static bool spl_account(const uint8_t *owner, const uint8_t *program, const uint8_t *mint, uint8_t out[32])
{
    uint8_t b[150];
    memcpy(b, owner, 32U); memcpy(b + 32, program, 32U); memcpy(b + 64, mint, 32U); memcpy(b + 97, ATA, 32U); memcpy(b + 129, "ProgramDerivedAddress", 21U);
    for (unsigned bump = 256U; bump-- > 0U; ) {
        b[96] = (uint8_t)bump;
        if (!cv_sha256(b, 150U, out)) { return false; }
        if (!cv_ed_on_curve(out)) { return true; }
    }
    return false;
}
static bool spl_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    static const uint8_t sys[32] = { 0U };
    uint8_t from[32], dest[32], be[32], own[32];
    uint64_t prog = cv_rd_le(r, 1U), open = cv_rd_le(r, 1U);
    const uint8_t *to = cv_rd(r, 32U), *mint = cv_rd(r, 32U);
    uint64_t v = cv_rd_le(r, 8U), dec = cv_rd_le(r, 1U);
    const uint8_t *block = cv_rd(r, 32U);
    if (r->bad || prog > 1U || open > 1U || v == 0U || dec > 18U || !cv_ed_on_curve(to)) { return false; }
    memcpy(own, pub, 32U);
    if (!spl_account(own, TOKEN[prog], mint, from) || !spl_account(to, TOKEN[prog], mint, dest) || memcmp(from, dest, 32U) == 0) { return false; }
    /* payer, from, to | (owner, system) , mint, token program, (account program) */
    uint8_t n = (open == 1U) ? 8U : 5U;
    cv_w8(w, 1U); cv_w8(w, 0U); cv_w8(w, (uint8_t)(n - 3U)); cv_w8(w, n);
    cv_w(w, own, 32U); cv_w(w, from, 32U); cv_w(w, dest, 32U); cv_w(w, mint, 32U); cv_w(w, TOKEN[prog], 32U);
    if (open == 1U) { cv_w(w, to, 32U); cv_w(w, sys, 32U); cv_w(w, ATA, 32U); }
    cv_w(w, block, 32U);
    cv_w8(w, (open == 1U) ? 2U : 1U);
    if (open == 1U) { static const uint8_t ix[10] = { 7U, 6U, 0U, 2U, 5U, 3U, 6U, 4U, 1U, 1U }; cv_w(w, ix, 10U); }
    static const uint8_t tr[8] = { 4U, 4U, 1U, 3U, 2U, 0U, 10U, 12U };
    cv_w(w, tr, 8U); cv_w_le(w, v, 8U); cv_w8(w, (uint8_t)dec);
    if (w->bad) { return false; }
    m->d = w->p; m->n = w->n;
    NET(s, "Solana", "SPL");
    snprintf(s->fee, sizeof(s->fee), (open == 1U) ? "0.000005 SOL + 0.00204 SOL account" : "0.000005 SOL");
    memset(be, 0, sizeof(be));
    for (unsigned i = 0U; i < 8U; i++) { be[31U - i] = (uint8_t)(v >> (8U * i)); }
    if (!cv_base58_with(cv_b58_btc, to, 32U, s->recipient, sizeof(s->recipient)) || !cv_token_amount(CV_TOKNET_SOLANA, mint, 32U, be, s)) { return false; }
    const cv_token2_t *t = cv_token_find(CV_TOKNET_SOLANA, mint, 32U);
    return (t == NULL || t->decimals == dec) &&
           (open == 0U || cv_line(s, "They have no account for this token yet. You pay to open it.", "", 0U));
}
static bool spl_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t p[32]; return cv_ed_pub(k, p) && cv_base58_with(cv_b58_btc, p, 32U, o, n); }
CV_BUILT_COIN(cv_spl_adapter, CV_COIN_ID_SPL, 501U, CV_CURVE_ED25519, "SPL", "Solana", spl_build, spl_addr);

/* Whole tokens when the device knows the token itself, else raw units; the token's address always follows. */
const cv_token2_t *cv_token_find(unsigned net, const uint8_t *id, size_t n)
{
    for (unsigned i = 0U; i < cv_token2_count; i++) { if (cv_tokens2[i].net == net && memcmp(cv_tokens2[i].id, id, n) == 0) { return &cv_tokens2[i]; } }
    return NULL;
}
bool cv_token_amount(unsigned net, const uint8_t *id, size_t n, const uint8_t amount[32], cv_clear_sign_summary_t *s)
{
    char a[48];
    const cv_token2_t *t = cv_token_find(net, id, n);
    if (net == CV_TOKNET_TRON) { if (!trx_text(id, a, sizeof(a))) { return false; } } else if (!cv_base58_with(cv_b58_btc, id, n, a, sizeof(a))) { return false; }
    snprintf(s->token_symbol, sizeof(s->token_symbol), "%s", (t != NULL) ? t->symbol : "TOKEN");
    return cv_line(s, (t != NULL) ? "Token: " : "UNKNOWN token: ", a, strlen(a)) &&
           cv_amount_be(amount, 32U, (t != NULL) ? t->decimals : 0U, (t != NULL) ? t->symbol : "units", s->amount, sizeof(s->amount));
}
