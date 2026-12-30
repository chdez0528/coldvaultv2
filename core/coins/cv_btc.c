/*
 * Bitcoin payments. The request never contains a hash or a change address: the
 * device builds the whole transaction itself and hashes what it showed.
 *
 *   u8 format = 1
 *   u8 inputs (1..20), each: txid 32 (as hashed), u32 vout, u8 chain (0|1), u32 index
 *   u8 outputs (1..2), each: u64 amount, u8 kind
 *        kind 0, someone else:  u8 script length, script
 *        kind 1, own change:    u32 index on chain 1
 * Numbers are little-endian. Exactly one output pays someone else.
 * Version 2, lock time 0, sequence 0xFFFFFFFD on every input.
 */
#include "cv_btc.h"
#include <stdio.h>
#include <string.h>
#include "mbedtls/ripemd160.h"
#include "mbedtls/sha256.h"
#include <secp256k1.h>

#define MAX_SATS 2100000000000000ULL
#define SEQUENCE 0xFFFFFFFDU

static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static uint64_t le64(const uint8_t *p) { return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32); }
static void put32(uint8_t *p, uint32_t v) { for (unsigned i = 0U; i < 4U; i++) { p[i] = (uint8_t)(v >> (8U * i)); } }
static void put64(uint8_t *p, uint64_t v) { for (unsigned i = 0U; i < 8U; i++) { p[i] = (uint8_t)(v >> (8U * i)); } }

/* ------------------------------------------------- previous transactions */
typedef struct { uint8_t txid[32]; uint32_t vout; uint64_t amount; } prev_t;
static prev_t g_prev[CV_BTC_MAX_INPUTS];
static unsigned g_prevs;

typedef enum { VERSION, INS, IN_POINT, IN_LEN, IN_SCRIPT, IN_SEQ, OUTS, OUT_AMOUNT, OUT_LEN, OUT_SCRIPT, LOCKTIME, FINISHED, BROKEN } phase_t;
static struct {
    mbedtls_sha256_context sha;
    phase_t phase;
    bool open, found, first;            /* first: next byte starts a length */
    uint32_t left, want, item, count;
    unsigned got;
    uint64_t val, amount;
} T;

static void enter(phase_t p, uint32_t bytes) { T.phase = p; T.left = bytes; T.got = 0U; T.val = 0U; T.first = (p == INS || p == IN_LEN || p == OUTS || p == OUT_LEN); }
static void leave(void)
{
    uint32_t v = (uint32_t)T.val;
    switch (T.phase) {
        case VERSION:   enter(INS, 1U); break;
        case INS:       if (v == 0U) { T.phase = BROKEN; } else { T.count = v; T.item = 0U; enter(IN_POINT, 36U); } break;
        case IN_POINT:  enter(IN_LEN, 1U); break;
        case IN_LEN:    if (v == 0U) { enter(IN_SEQ, 4U); } else { enter(IN_SCRIPT, v); } break;
        case IN_SCRIPT: enter(IN_SEQ, 4U); break;
        case IN_SEQ:    if (++T.item < T.count) { enter(IN_POINT, 36U); } else { enter(OUTS, 1U); } break;
        case OUTS:      if (v == 0U) { T.phase = BROKEN; } else { T.count = v; T.item = 0U; enter(OUT_AMOUNT, 8U); } break;
        case OUT_AMOUNT:
            if (T.val > MAX_SATS) { T.phase = BROKEN; break; }
            if (T.item == T.want) { T.amount = T.val; T.found = true; }
            enter(OUT_LEN, 1U);
            break;
        case OUT_LEN:
            if (v != 0U) { enter(OUT_SCRIPT, v); break; }
            /* fall through */
        case OUT_SCRIPT: if (++T.item < T.count) { enter(OUT_AMOUNT, 8U); } else { enter(LOCKTIME, 4U); } break;
        case LOCKTIME:  T.phase = FINISHED; break;
        default:        T.phase = BROKEN; break;
    }
}
static void feed(uint8_t b)
{
    if (T.phase >= FINISHED) { T.phase = BROKEN; return; }      /* bytes after the end */
    if (T.first) {
        T.first = false;
        if (b == 0xFFU) { T.phase = BROKEN; return; }
        if (b >= 0xFDU) { T.left = (b == 0xFDU) ? 2U : 4U; return; }
        T.val = b;
        leave();
        return;
    }
    if (T.got < 8U) { T.val |= (uint64_t)b << (8U * T.got); T.got++; }
    if (--T.left == 0U) { leave(); }
}
bool cv_btc_prev(uint8_t flags, uint32_t vout, const uint8_t *d, size_t n)
{
    if ((flags & CV_BTC_PREV_CLEAR) != 0U) { g_prevs = 0U; }
    if ((flags & CV_BTC_PREV_START) != 0U) {
        if (T.open) { mbedtls_sha256_free(&T.sha); }
        memset(&T, 0, sizeof(T));
        mbedtls_sha256_init(&T.sha);
        T.open = mbedtls_sha256_starts(&T.sha, 0) == 0;
        T.want = vout;
        enter(VERSION, 4U);
    }
    if (!T.open) { return false; }
    bool ok = n == 0U || mbedtls_sha256_update(&T.sha, d, n) == 0;
    for (size_t i = 0U; i < n && T.phase != BROKEN; i++) { feed(d[i]); }
    ok = ok && T.phase != BROKEN;
    if (ok && (flags & CV_BTC_PREV_END) == 0U) { return true; }
    uint8_t h[32];
    ok = ok && T.phase == FINISHED && T.found && g_prevs < CV_BTC_MAX_INPUTS &&
         mbedtls_sha256_finish(&T.sha, h) == 0 && mbedtls_sha256(h, 32U, h, 0) == 0;
    if (ok) {
        prev_t *p = &g_prev[g_prevs++];
        memcpy(p->txid, h, 32U);
        p->vout = T.want;
        p->amount = T.amount;
    }
    mbedtls_sha256_free(&T.sha);
    T.open = false;
    return ok;
}

/* ------------------------------------------------------------------ keys */
static bool hash160(const uint8_t *d, size_t n, uint8_t out[20])
{
    uint8_t h[32];
    return mbedtls_sha256(d, n, h, 0) == 0 && mbedtls_ripemd160(h, 32U, out) == 0;
}
static bool public_key(const secp256k1_context *c, const cv_hd_key_t *k, uint8_t out[33])
{
    secp256k1_pubkey p;
    size_t n = 33U;
    return secp256k1_ec_pubkey_create(c, &p, k->privkey) == 1 &&
           secp256k1_ec_pubkey_serialize(c, out, &n, &p, SECP256K1_EC_COMPRESSED) == 1 && n == 33U;
}
static bool own_key(const cv_hd_key_t *account, uint32_t chain, uint32_t index, cv_hd_key_t *k)
{
    const uint32_t path[2] = { chain, index };
    return chain <= 1U && index < CV_BTC_MAX_INDEX && cv_hd_derive_child(account, path, 2U, k) == CV_CRYPTO_OK;
}
cv_coin_err_t cv_btc_account(const cv_hd_key_t *a, uint8_t out[CV_BTC_ACCOUNT_LEN])
{
    secp256k1_context *c = cv_secp256k1_context();
    bool ok = c != NULL && public_key(c, a, out);
    if (ok) { memcpy(out + 33, a->chain_code, 32U); }
    if (c != NULL) { secp256k1_context_destroy(c); }
    return ok ? CV_COIN_OK : CV_COIN_ERR_SIGN_FAIL;
}
static cv_coin_err_t address(const char *hrp, const cv_hd_key_t *k, char *out, size_t max)
{
    uint8_t pub[33], h[20];
    if (k == NULL || out == NULL) { return CV_COIN_ERR_INVALID_ARG; }
    secp256k1_context *c = cv_secp256k1_context();
    bool ok = c != NULL && public_key(c, k, pub) && hash160(pub, 33U, h) && cv_segwit_encode(hrp, 0U, h, 20U, out, max);
    if (c != NULL) { secp256k1_context_destroy(c); }
    return ok ? CV_COIN_OK : CV_COIN_ERR_SIGN_FAIL;
}

/* --------------------------------------------------------------- request */
typedef struct { const uint8_t *point; uint32_t chain, index; uint64_t amount; } in_t;     /* point: txid and vout, 36 bytes */
typedef struct { uint64_t amount; uint8_t script[42]; uint8_t len; bool change; } out_t;
typedef struct { in_t in[CV_BTC_MAX_INPUTS]; unsigned ins; out_t out[2]; unsigned outs; uint64_t total, paid; } tx_t;

/* The five standard kinds of output. Anything else has no address to show. */
static bool script_address(const uint8_t *s, size_t n, bool test, char *out, size_t max)
{
    const char *hrp = test ? "tb" : "bc";
    uint8_t b[25], h[32];
    if (n == 22U && s[0] == 0x00U && s[1] == 20U) { return cv_segwit_encode(hrp, 0U, s + 2, 20U, out, max); }
    if (n == 34U && s[0] == 0x00U && s[1] == 32U) { return cv_segwit_encode(hrp, 0U, s + 2, 32U, out, max); }
    if (n == 34U && s[0] == 0x51U && s[1] == 32U) { return cv_segwit_encode(hrp, 1U, s + 2, 32U, out, max); }
    if (n == 25U && s[0] == 0x76U && s[1] == 0xA9U && s[2] == 20U && s[23] == 0x88U && s[24] == 0xACU) { b[0] = test ? 0x6FU : 0x00U; memcpy(b + 1, s + 3, 20U); }
    else if (n == 23U && s[0] == 0xA9U && s[1] == 20U && s[22] == 0x87U) { b[0] = test ? 0xC4U : 0x05U; memcpy(b + 1, s + 2, 20U); }
    else { return false; }
    if (mbedtls_sha256(b, 21U, h, 0) != 0 || mbedtls_sha256(h, 32U, h, 0) != 0) { return false; }
    memcpy(b + 21, h, 4U);
    return cv_base58_encode(b, 25U, out, max);
}
static cv_coin_err_t read_tx(const secp256k1_context *c, const cv_hd_key_t *account, const uint8_t *d, size_t n, tx_t *t)
{
    size_t p = 0U;
    unsigned others = 0U;
    memset(t, 0, sizeof(*t));
    if (n < 2U || d[p++] != 1U) { return CV_COIN_ERR_PARSE_FAIL; }
    t->ins = d[p++];
    if (t->ins == 0U || t->ins > CV_BTC_MAX_INPUTS || n < p + (41U * (size_t)t->ins) + 1U) { return CV_COIN_ERR_PARSE_FAIL; }
    for (unsigned i = 0U; i < t->ins; i++, p += 41U) {
        in_t *in = &t->in[i];
        in->point = d + p; in->chain = d[p + 36U]; in->index = le32(d + p + 37U);
        if (in->chain > 1U || in->index >= CV_BTC_MAX_INDEX) { return CV_COIN_ERR_PARSE_FAIL; }
        for (unsigned j = 0U; j < i; j++) { if (memcmp(in->point, t->in[j].point, 36U) == 0) { return CV_COIN_ERR_PARSE_FAIL; } }
        const prev_t *found = NULL;
        for (unsigned j = 0U; j < g_prevs; j++) { if (memcmp(g_prev[j].txid, in->point, 32U) == 0 && g_prev[j].vout == le32(in->point + 32)) { found = &g_prev[j]; } }
        if (found == NULL) { return CV_COIN_ERR_BLIND_SIGN_REFUSED; }    /* amount not proven */
        in->amount = found->amount;
        t->total += in->amount;                        /* 20 times MAX_SATS cannot overflow */
    }
    t->outs = d[p++];
    if (t->outs == 0U || t->outs > 2U) { return CV_COIN_ERR_PARSE_FAIL; }
    for (unsigned i = 0U; i < t->outs; i++) {
        out_t *o = &t->out[i];
        if (n < p + 10U) { return CV_COIN_ERR_PARSE_FAIL; }
        o->amount = le64(d + p);
        uint8_t kind = d[p + 8U];
        p += 9U;
        if (o->amount == 0U || o->amount > MAX_SATS || kind > 1U) { return CV_COIN_ERR_PARSE_FAIL; }
        if (kind == 0U) {
            o->len = d[p++];
            if (o->len == 0U || o->len > sizeof(o->script) || n < p + o->len) { return CV_COIN_ERR_PARSE_FAIL; }
            memcpy(o->script, d + p, o->len);
            p += o->len;
            others++;
        } else {
            cv_hd_key_t k;
            uint8_t pub[33];
            if (n < p + 4U) { return CV_COIN_ERR_PARSE_FAIL; }
            bool ok = own_key(account, 1U, le32(d + p), &k) && public_key(c, &k, pub) && hash160(pub, 33U, o->script + 2);
            cv_hd_key_zeroize(&k);
            if (!ok) { return CV_COIN_ERR_PARSE_FAIL; }
            o->script[0] = 0x00U; o->script[1] = 20U; o->len = 22U; o->change = true;
            p += 4U;
        }
        t->paid += o->amount;
    }
    return (p == n && others == 1U && t->paid <= t->total) ? CV_COIN_OK : CV_COIN_ERR_PARSE_FAIL;
}
static void sats(uint64_t v, bool test, char *out, size_t max)
{
    snprintf(out, max, "%lu.%08lu %s", (unsigned long)(v / 100000000ULL), (unsigned long)(v % 100000000ULL), test ? "test BTC" : "BTC");
}
static cv_coin_err_t parse(bool test, const cv_hd_key_t *account, const uint8_t *raw, size_t n, cv_clear_sign_summary_t *s)
{
    tx_t t;
    if (account == NULL || raw == NULL || s == NULL) { return CV_COIN_ERR_INVALID_ARG; }
    memset(s, 0, sizeof(*s));
    secp256k1_context *c = cv_secp256k1_context();
    if (c == NULL) { return CV_COIN_ERR_SIGN_FAIL; }
    cv_coin_err_t rc = read_tx(c, account, raw, n, &t);
    secp256k1_context_destroy(c);
    if (rc != CV_COIN_OK) { s->warning_flags = CV_WARN_BLIND_SIGN_BLOCKED; return rc; }
    const out_t *to = t.out[0].change ? &t.out[1] : &t.out[0];
    uint64_t fee = t.total - t.paid;
    snprintf(s->network, sizeof(s->network), test ? "Bitcoin Testnet" : "Bitcoin");
    snprintf(s->token_symbol, sizeof(s->token_symbol), "BTC");
    if (!script_address(to->script, to->len, test, s->recipient, sizeof(s->recipient))) {
        s->warning_flags = CV_WARN_BLIND_SIGN_BLOCKED;
        return CV_COIN_ERR_BLIND_SIGN_REFUSED;
    }
    sats(to->amount, test, s->amount, sizeof(s->amount));
    sats(fee, test, s->fee, sizeof(s->fee));
    if (fee > 1000000ULL || (fee > 5000ULL && fee > to->amount / 5U)) { s->warning_flags |= CV_WARN_HIGH_FEE; }
    return CV_COIN_OK;
}

/* --------------------------------------------------------------- signing */
static bool sha2(mbedtls_sha256_context *c, uint8_t out[32])
{ return mbedtls_sha256_finish(c, out) == 0 && mbedtls_sha256(out, 32U, out, 0) == 0; }
static cv_coin_err_t sign(bool test, const cv_hd_key_t *account, const uint8_t *raw, size_t n, uint8_t *sig, size_t *len)
{
    cv_clear_sign_summary_t shown;
    tx_t t;
    uint8_t points[32], seqs[32], outs[32], b[12];
    if (sig == NULL || len == NULL || parse(test, account, raw, n, &shown) != CV_COIN_OK) { return CV_COIN_ERR_PARSE_FAIL; }
    secp256k1_context *c = cv_secp256k1_context();
    if (c == NULL) { return CV_COIN_ERR_SIGN_FAIL; }
    mbedtls_sha256_context h[3];
    bool ok = read_tx(c, account, raw, n, &t) == CV_COIN_OK && *len >= t.ins * CV_BTC_SIG_LEN;
    for (unsigned i = 0U; i < 3U; i++) { mbedtls_sha256_init(&h[i]); ok = mbedtls_sha256_starts(&h[i], 0) == 0 && ok; }
    put32(b, SEQUENCE);
    for (unsigned i = 0U; ok && i < t.ins; i++) { ok = mbedtls_sha256_update(&h[0], t.in[i].point, 36U) == 0 && mbedtls_sha256_update(&h[1], b, 4U) == 0; }
    for (unsigned i = 0U; ok && i < t.outs; i++) {
        put64(b, t.out[i].amount); b[8] = t.out[i].len;
        ok = mbedtls_sha256_update(&h[2], b, 9U) == 0 && mbedtls_sha256_update(&h[2], t.out[i].script, t.out[i].len) == 0;
    }
    ok = ok && sha2(&h[0], points) && sha2(&h[1], seqs) && sha2(&h[2], outs);
    for (unsigned i = 0U; i < 3U; i++) { mbedtls_sha256_free(&h[i]); }

    for (unsigned i = 0U; ok && i < t.ins; i++) {
        uint8_t m[4 + 32 + 32 + 36 + 26 + 8 + 4 + 32 + 4 + 4], d[32], *out = sig + (i * CV_BTC_SIG_LEN);
        cv_hd_key_t k;
        secp256k1_ecdsa_signature s;
        secp256k1_pubkey pub;
        size_t p = 0U;
        ok = own_key(account, t.in[i].chain, t.in[i].index, &k) && public_key(c, &k, out);
        put32(m, 2U); p = 4U;
        memcpy(m + p, points, 32U); p += 32U;
        memcpy(m + p, seqs, 32U); p += 32U;
        memcpy(m + p, t.in[i].point, 36U); p += 36U;
        m[p++] = 25U; m[p++] = 0x76U; m[p++] = 0xA9U; m[p++] = 20U;
        ok = ok && hash160(out, 33U, m + p); p += 20U;
        m[p++] = 0x88U; m[p++] = 0xACU;
        put64(m + p, t.in[i].amount); p += 8U;
        put32(m + p, SEQUENCE); p += 4U;
        memcpy(m + p, outs, 32U); p += 32U;
        put32(m + p, 0U); p += 4U;                     /* lock time */
        put32(m + p, 1U); p += 4U;                     /* SIGHASH_ALL */
        ok = ok && mbedtls_sha256(m, p, d, 0) == 0 && mbedtls_sha256(d, 32U, d, 0) == 0 &&
             secp256k1_ecdsa_sign(c, &s, d, k.privkey, NULL, NULL) == 1 &&
             /* Check it before it leaves: a glitched signature can leak the key. */
             secp256k1_ec_pubkey_parse(c, &pub, out, 33U) == 1 && secp256k1_ecdsa_verify(c, &s, d, &pub) == 1 &&
             secp256k1_ecdsa_signature_serialize_compact(c, out + 33, &s) == 1;
        cv_hd_key_zeroize(&k);
    }
    secp256k1_context_destroy(c);
    if (ok) { *len = t.ins * CV_BTC_SIG_LEN; g_prevs = 0U; } else { cv_secure_zeroize(sig, *len); }
    return ok ? CV_COIN_OK : CV_COIN_ERR_SIGN_FAIL;
}

static cv_coin_err_t no_parse(const uint8_t *r, size_t n, cv_clear_sign_summary_t *s) { (void)r; (void)n; (void)s; return CV_COIN_ERR_BLIND_SIGN_REFUSED; }
static cv_coin_err_t m_addr(const cv_hd_key_t *k, uint32_t t, char *o, size_t n) { (void)t; return address("bc", k, o, n); }
static cv_coin_err_t t_addr(const cv_hd_key_t *k, uint32_t t, char *o, size_t n) { (void)t; return address("tb", k, o, n); }
static cv_coin_err_t m_parse(const cv_hd_key_t *k, const uint8_t *r, size_t n, cv_clear_sign_summary_t *s) { return parse(false, k, r, n, s); }
static cv_coin_err_t t_parse(const cv_hd_key_t *k, const uint8_t *r, size_t n, cv_clear_sign_summary_t *s) { return parse(true, k, r, n, s); }
static cv_coin_err_t m_sign(const cv_hd_key_t *k, const uint8_t *r, size_t n, uint8_t *s, size_t *l) { return sign(false, k, r, n, s, l); }
static cv_coin_err_t t_sign(const cv_hd_key_t *k, const uint8_t *r, size_t n, uint8_t *s, size_t *l) { return sign(true, k, r, n, s, l); }

const cv_coin_adapter_t cv_btc_adapter = { CV_COIN_ID_BTC, 0U, CV_CURVE_SECP256K1, "BTC", "Bitcoin", no_parse, m_addr, m_sign, m_parse };
const cv_coin_adapter_t cv_btc_test_adapter = { CV_COIN_ID_BTC_TEST, 1U, CV_CURVE_SECP256K1, "tBTC", "Bitcoin Testnet", no_parse, t_addr, t_sign, t_parse };
