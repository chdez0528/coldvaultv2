/*
 * Toncoin, Cardano, Zcash and Kaspa. The request holds facts, the device writes
 * the payment. Numbers in requests are little-endian.
 */
#include "cv_coins_more.h"
#include <stdio.h>
#include <string.h>

/* ----------------------------------------------------------------- Toncoin
 * Wallet contract v4R2, the usual one. Address and payment are "cells": a cell's
 * hash covers its bits and the hashes of the cells below it.
 * i8 workchain, 32 destination, u8 bounce, u64 nanoton, u32 wallet's payment count, u32 good until, u8 length + comment
 * Payment: 14 bytes of the signed cell, then the message cell's bytes. */
#define TON_WALLET_ID 0x29A9A317U
static bool ton_text(uint8_t flag, uint8_t wc, const uint8_t id[32], char *o, size_t n)
{
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    uint8_t b[36];
    b[0] = flag; b[1] = wc; memcpy(b + 2, id, 32U);
    uint16_t c = cv_crc16(b, 34U);
    b[34] = (uint8_t)(c >> 8); b[35] = (uint8_t)c;
    if (n < 49U) { return false; }
    for (unsigned i = 0U; i < 12U; i++) {
        uint32_t v = ((uint32_t)b[3U * i] << 16) | ((uint32_t)b[(3U * i) + 1U] << 8) | b[(3U * i) + 2U];
        for (unsigned j = 0U; j < 4U; j++) { o[(4U * i) + j] = b64[(v >> (18U - (6U * j))) & 63U]; }
    }
    o[48] = '\0';
    return true;
}
static bool ton_addr(const cv_hd_key_t *k, char *o, size_t n)
{
    static const uint8_t code[32] = { 0xFE,0xB5,0xFF,0x68,0x20,0xE2,0xFF,0x0D,0x94,0x83,0xE7,0xE0,0xD6,0x2C,0x81,0x7D,0x84,0x67,0x89,0xFB,0x4A,0xE5,0x80,0xC8,0x78,0x86,0x6D,0x95,0x9D,0xAB,0xD5,0xC0 };
    uint8_t p[32], h[32], b[80];
    cv_w_t w = { b, 0U, sizeof(b), false };
    if (!cv_ed_pub(k, p)) { return false; }
    cv_w8(&w, 0U); cv_w8(&w, 81U);                     /* fresh data: count 0, wallet id, key, no plugins; 321 bits */
    cv_w_be(&w, 0U, 4U); cv_w_be(&w, TON_WALLET_ID, 4U); cv_w(&w, p, 32U); cv_w8(&w, 0x40U);
    if (!cv_sha256(b, w.n, h)) { return false; }
    w.n = 0U;                                         /* the wallet's first state: 5 bits, code (7 deep) and data */
    cv_w8(&w, 2U); cv_w8(&w, 1U); cv_w8(&w, 0x34U);
    cv_w_be(&w, 7U, 2U); cv_w_be(&w, 0U, 2U); cv_w(&w, code, 32U); cv_w(&w, h, 32U);
    return !w.bad && cv_sha256(b, w.n, h) && ton_text(0x51U, 0U, h, o, n);
}
static bool ton_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    (void)pub;
    uint8_t wc = *cv_rd(r, 1U); const uint8_t *to = cv_rd(r, 32U); uint8_t bounce = *cv_rd(r, 1U);
    uint64_t v = cv_rd_le(r, 8U), seq = cv_rd_le(r, 4U), until = cv_rd_le(r, 4U), len = cv_rd_le(r, 1U);
    if (len > 60U) { return false; }                  /* what fits in the message itself */
    const uint8_t *memo = cv_rd(r, (size_t)len);
    if (r->bad || (wc != 0U && wc != 0xFFU) || bounce > 1U || v == 0U || until == 0xFFFFFFFFU) { return false; }
    uint8_t msg[130], in[132], h[32];
    cv_w_t x = { msg, 0U, sizeof(msg), false };
    unsigned nb = 1U; while (nb < 8U && (v >> (8U * nb)) != 0U) { nb++; }
    /* 4 flag bits, 2 for no sender, 100 + workchain + id, then amount length: the pieces sit half a byte off */
    uint8_t head[36];
    head[0] = wc; memcpy(head + 1, to, 32U);
    uint32_t bits = 0U; unsigned have = 0U;
#define PUT(val, cnt) do { bits = (bits << (cnt)) | (uint32_t)(val); have += (cnt); while (have >= 8U) { cv_w8(&x, (uint8_t)(bits >> (have - 8U))); have -= 8U; bits &= (1U << have) - 1U; } } while (0)
    PUT((bounce != 0U) ? 6U : 4U, 4U);                      /* message, no hypercube routing, bounce, not bounced */
    PUT(0U, 2U); PUT(4U, 3U);
    for (unsigned i = 0U; i < 33U; i++) { PUT(head[i], 8U); }
    PUT(nb, 4U);
    for (unsigned i = nb; i > 0U; i--) { PUT((v >> (8U * (i - 1U))) & 255U, 8U); }
    for (unsigned i = 0U; i < 107U; i++) { PUT(0U, 1U); }          /* nothing else sent, fees and times left to the network, no state, text here */
#undef PUT
    if (have != 0U) { return false; }
    if (len > 0U) { cv_w_be(&x, 0U, 4U); cv_w(&x, memo, (size_t)len); }
    cv_w_be(w, TON_WALLET_ID, 4U); cv_w_be(w, until, 4U); cv_w_be(w, seq, 4U); cv_w8(w, 0U); cv_w8(w, 3U);      /* simple send, fee on top */
    cv_w_t y = { in, 0U, sizeof(in), false };
    cv_w8(&y, 0U); cv_w8(&y, (uint8_t)(2U * x.n)); cv_w(&y, msg, x.n);
    if (x.bad || y.bad || w->bad || !cv_sha256(in, y.n, h)) { return false; }
    y.n = 0U;
    cv_w8(&y, 1U); cv_w8(&y, 28U); cv_w(&y, w->p, 14U); cv_w_be(&y, 0U, 2U); cv_w(&y, h, 32U);
    if (y.bad || !cv_sha256(in, y.n, m->hash)) { return false; }
    m->d = m->hash; m->n = 32U;
    cv_w(w, msg, x.n);
    cv_say_net(s, "TON", "TON");
    snprintf(s->fee, sizeof(s->fee), "Set by the network, usually under 0.01 TON");
    return ton_text((bounce != 0U) ? 0x11U : 0x51U, wc, to, s->recipient, sizeof(s->recipient)) && cv_say_amount(s, v, 9U, "TON") &&
           ((len > 0U) ? cv_line(s, "Comment: ", memo, (size_t)len) : cv_line(s, "No comment. Exchanges need one.", "", 0U));
}
CV_BUILT_COIN(cv_ton_adapter, CV_COIN_ID_TON, 607U, CV_CURVE_ED25519, "TON", "Toncoin", ton_build, ton_addr);

/* ----------------------------------------------------------------- Cardano
 * u8 length + address, u64 lovelace, u64 fee, u64 last slot, u64 change (0: none), u8 inputs, then per input 32 id and u16 number.
 * The network itself refuses a payment whose inputs differ from amount, fee and change, so a wrong claim cannot cost anything.
 * The key given is the account; money and staking keys are its children 0/0 and 2/0. */
static uint8_t ada_own[57];
static bool ada_child(const cv_hd_key_t *acct, uint32_t chain, cv_hd_key_t *out) { const uint32_t p[2] = { chain, 0U }; return cv_hd_derive_child(acct, p, 2U, out) == CV_CRYPTO_OK; }
static bool ada_ours(const cv_hd_key_t *acct)
{
    bool ok = true;
    ada_own[0] = 0x01U;
    for (unsigned i = 0U; i < 2U; i++) {
        cv_hd_key_t c; uint8_t p[32];
        ok = ok && ada_child(acct, 2U * i, &c) && cv_ed_pub(&c, p);
        cv_blake2b(p, 32U, ada_own + 1U + (28U * i), 28U);
        cv_hd_key_zeroize(&c);
    }
    return ok;
}
static bool ada_addr(const cv_hd_key_t *k, char *o, size_t n) { return ada_ours(k) && cv_bech32("addr", ada_own, 57U, o, n); }
static void cbor(cv_w_t *w, unsigned major, uint64_t v)
{
    uint8_t t = (uint8_t)(major << 5);
    if (v < 24U) { cv_w8(w, (uint8_t)(t | v)); }
    else { unsigned b = (v < 256U) ? 0U : (v < 65536U) ? 1U : (v <= 0xFFFFFFFFU) ? 2U : 3U; cv_w8(w, (uint8_t)(t | (24U + b))); cv_w_be(w, v, 1U << b); }
}
static bool ada_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    (void)pub;
    uint64_t alen = cv_rd_le(r, 1U);
    if (alen != 57U && alen != 29U) { return false; }
    const uint8_t *to = cv_rd(r, (size_t)alen);
    uint64_t v = cv_rd_le(r, 8U), f = cv_rd_le(r, 8U), ttl = cv_rd_le(r, 8U), change = cv_rd_le(r, 8U), n = cv_rd_le(r, 1U);
    /* mainnet addresses held by a key: with either kind of staking part, or none */
    if (r->bad || !((alen == 57U && (to[0] == 0x01U || to[0] == 0x21U)) || (alen == 29U && to[0] == 0x61U)) || n == 0U || n > 20U || ttl == 0U) { return false; }
    cbor(w, 5U, 4U);
    cbor(w, 0U, 0U); cbor(w, 6U, 258U); cbor(w, 4U, n);
    for (uint64_t i = 0U; i < n; i++) { const uint8_t *id = cv_rd(r, 32U); uint64_t ix = cv_rd_le(r, 2U); cbor(w, 4U, 2U); cbor(w, 2U, 32U); cv_w(w, id, 32U); cbor(w, 0U, ix); }
    cbor(w, 0U, 1U); cbor(w, 4U, (change != 0U) ? 2U : 1U);
    cbor(w, 4U, 2U); cbor(w, 2U, alen); cv_w(w, to, (size_t)alen); cbor(w, 0U, v);
    if (change != 0U) { cbor(w, 4U, 2U); cbor(w, 2U, 57U); cv_w(w, ada_own, 57U); cbor(w, 0U, change); }
    cbor(w, 0U, 2U); cbor(w, 0U, f); cbor(w, 0U, 3U); cbor(w, 0U, ttl);
    if (r->bad || w->bad) { return false; }
    cv_blake2b(w->p, w->n, m->hash, 32U);
    m->d = m->hash; m->n = 32U;
    cv_say_net(s, "Cardano", "ADA");
    return cv_bech32("addr", to, (size_t)alen, s->recipient, sizeof(s->recipient)) && cv_say_amount(s, v, 6U, "ADA") && cv_say_fee(s, f, 6U, "ADA", 2000000U);
}
static cv_coin_err_t ada_p(const uint8_t *r, size_t n, cv_clear_sign_summary_t *s) { return cv_build_parse(ada_build, r, n, s); }
static cv_coin_err_t ada_s(const cv_hd_key_t *acct, const uint8_t *r, size_t n, uint8_t *o, size_t *l)
{
    cv_hd_key_t pay;
    cv_coin_err_t e = (acct != NULL && acct->curve == CV_CURVE_CARDANO && ada_ours(acct) && ada_child(acct, 0U, &pay)) ? cv_build_sign(ada_build, &pay, r, n, o, l) : CV_COIN_ERR_SIGN_FAIL;
    cv_hd_key_zeroize(&pay);
    return e;
}
static cv_coin_err_t ada_a(const cv_hd_key_t *k, uint32_t t, char *o, size_t n) { (void)t; return (k != NULL && o != NULL && k->curve == CV_CURVE_CARDANO && ada_addr(k, o, n)) ? CV_COIN_OK : CV_COIN_ERR_SIGN_FAIL; }
const cv_coin_adapter_t cv_ada_adapter = { .coin_id = CV_COIN_ID_ADA, .slip44_coin_type = 1815U, .curve = CV_CURVE_CARDANO, .symbol = "ADA", .name = "Cardano", .parse_tx = ada_p, .derive_address = ada_a, .sign_tx = ada_s, .purpose = 1852U };

/* ------------------------------------------------------------------- Zcash
 * Public (t1) money only, one address, version 5 payments (ZIP-225, ZIP-244). Each signature
 * covers the amounts of every input, so a computer cannot hide a fee by misstating one.
 * u8 kind (0 key, 1 script), 20 destination, u64 amount, u64 fee, u32 rule set, u32 last block, u8 inputs, then per input 32 id, u32 number, u64 value.
 * Answer: public key 33, one 64-byte signature per input, 20 header bytes, outputs. */
#define ZEC_MAX 20U
static bool zec_id(const uint8_t pub[33], uint8_t id[20]) { return cv_hash160(pub, 33U, id); }
static bool zec_text(unsigned kind, const uint8_t id[20], char *o, size_t n) { const uint8_t v[2] = { 0x1CU, (kind != 0U) ? 0xBDU : 0xB8U }; return cv_base58check(cv_b58_btc, v, 2U, id, 20U, o, n); }
static bool zec_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t p[33], id[20]; return cv_secp_pub(k, p, NULL) && zec_id(p, id) && zec_text(0U, id, o, n); }
static size_t zec_script(unsigned kind, const uint8_t id[20], uint8_t o[26])
{
    if (kind != 0U) { o[0] = 23U; o[1] = 0xA9U; o[2] = 20U; memcpy(o + 3, id, 20U); o[23] = 0x87U; return 24U; }
    o[0] = 25U; o[1] = 0x76U; o[2] = 0xA9U; o[3] = 20U; memcpy(o + 4, id, 20U); o[24] = 0x88U; o[25] = 0xACU;
    return 26U;
}
static void zec_out(cv_w_t *w, uint64_t v, unsigned kind, const uint8_t id[20]) { uint8_t s[26]; size_t n = zec_script(kind, id, s); cv_w_le(w, v, 8U); cv_w(w, s, n); }
static bool zec_hash(const char *name, const uint8_t *d, size_t n, uint8_t out[32]) { cv_blake2b_t c; cv_blake2b_init(&c, 32U, NULL, 0U, name); cv_blake2b_update(&c, d, n); cv_blake2b_final(&c, out); return true; }
/* k NULL: only show */
static cv_coin_err_t zec(const cv_hd_key_t *k, const uint8_t *raw, size_t n, cv_clear_sign_summary_t *s, uint8_t *out, size_t *len)
{
    cv_rd_t rd = { raw, n, false }, *r = &rd;
    unsigned kind = *cv_rd(r, 1U); const uint8_t *to = cv_rd(r, 20U);
    uint64_t v = cv_rd_le(r, 8U), f = cv_rd_le(r, 8U), rules = cv_rd_le(r, 4U), expiry = cv_rd_le(r, 4U), cnt = cv_rd_le(r, 1U), total = 0U;
    const uint64_t most = 2100000000000000ULL;
    if (r->bad || kind > 1U || cnt == 0U || cnt > ZEC_MAX || v == 0U || v > most || f > most || rules == 0U || expiry == 0U || n != 46U + (44U * (size_t)cnt)) { return CV_COIN_ERR_BLIND_SIGN_REFUSED; }
    const uint8_t *in = raw + 46;
    for (uint64_t i = 0U; i < cnt; i++) {
        (void)cv_rd(r, 36U);
        uint64_t x = cv_rd_le(r, 8U);
        if (x > most) { return CV_COIN_ERR_BLIND_SIGN_REFUSED; }
        total += x;
        for (uint64_t j = 0U; j < i; j++) { if (memcmp(in + (44U * i), in + (44U * j), 36U) == 0) { return CV_COIN_ERR_BLIND_SIGN_REFUSED; } }
    }
    if (total > most || total < v + f) { return CV_COIN_ERR_BLIND_SIGN_REFUSED; }
    uint64_t change = total - v - f;
    cv_say_net(s, "Zcash (public)", "ZEC");
    if (!zec_text(kind, to, s->recipient, sizeof(s->recipient)) || !cv_say_amount(s, v, 8U, "ZEC") || !cv_say_fee(s, f, 8U, "ZEC", 10000000U)) { return CV_COIN_ERR_BLIND_SIGN_REFUSED; }
    if (k == NULL) { return CV_COIN_OK; }

    uint8_t id[20], own[26], pay[100], d[6][32], h[32], name[17] = "ZcashTxHash_";
    size_t sigs = 33U + (64U * (size_t)cnt);
    if (*len < sigs + sizeof(pay) || !cv_secp_pub(k, out, NULL) || !zec_id(out, id)) { return CV_COIN_ERR_SIGN_FAIL; }
    size_t ownlen = zec_script(0U, id, own);
    cv_w_t w = { pay, 0U, sizeof(pay), false };
    cv_w_le(&w, 0x80000005U, 4U); cv_w_le(&w, 0x26A7270AU, 4U); cv_w_le(&w, rules, 4U); cv_w_le(&w, 0U, 4U); cv_w_le(&w, expiry, 4U);
    cv_w8(&w, (change != 0U) ? 2U : 1U);
    zec_out(&w, v, kind, to);
    if (change != 0U) { zec_out(&w, change, 0U, id); }
    if (w.bad) { return CV_COIN_ERR_SIGN_FAIL; }
    cv_blake2b_t c[4];
    static const char *const names[4] = { "ZTxIdPrevoutHash", "ZTxTrAmountsHash", "ZTxTrScriptsHash", "ZTxIdSequencHash" };
    static const uint8_t seq[4] = { 0xFFU, 0xFFU, 0xFFU, 0xFFU };
    for (unsigned i = 0U; i < 4U; i++) { cv_blake2b_init(&c[i], 32U, NULL, 0U, names[i]); }
    for (uint64_t i = 0U; i < cnt; i++) { cv_blake2b_update(&c[0], in + (44U * i), 36U); cv_blake2b_update(&c[1], in + (44U * i) + 36U, 8U); cv_blake2b_update(&c[2], own, ownlen); cv_blake2b_update(&c[3], seq, 4U); }
    for (unsigned i = 0U; i < 4U; i++) { cv_blake2b_final(&c[i], d[i]); }
    (void)zec_hash("ZTxIdOutputsHash", pay + 21, w.n - 21U, d[4]);
    uint8_t top[128];
    (void)zec_hash("ZTxIdHeadersHash", pay, 20U, top);
    (void)zec_hash("ZTxIdSaplingHash", NULL, 0U, top + 64);
    (void)zec_hash("ZTxIdOrchardHash", NULL, 0U, top + 96);
    for (unsigned i = 0U; i < 4U; i++) { name[12U + i] = (uint8_t)(rules >> (8U * i)); }
    for (uint64_t i = 0U; i < cnt; i++) {
        cv_blake2b_t t;
        cv_blake2b_init(&t, 32U, NULL, 0U, "Zcash___TxInHash");
        cv_blake2b_update(&t, in + (44U * i), 44U); cv_blake2b_update(&t, own, ownlen); cv_blake2b_update(&t, seq, 4U);
        cv_blake2b_final(&t, d[5]);
        static const uint8_t all = 1U;
        cv_blake2b_init(&t, 32U, NULL, 0U, "ZTxIdTranspaHash");
        cv_blake2b_update(&t, &all, 1U); cv_blake2b_update(&t, d, 192U);
        cv_blake2b_final(&t, top + 32);
        (void)zec_hash((const char *)name, top, 128U, h);
        uint8_t sig[65];
        if (!cv_secp_sign(k, h, sig)) { cv_secure_zeroize(out, *len); return CV_COIN_ERR_SIGN_FAIL; }
        memcpy(out + 33U + (64U * i), sig, 64U);
    }
    memcpy(out + sigs, pay, w.n);
    *len = sigs + w.n;
    return CV_COIN_OK;
}
static cv_coin_err_t zec_p(const uint8_t *r, size_t n, cv_clear_sign_summary_t *s)
{
    if (r == NULL || s == NULL) { return CV_COIN_ERR_INVALID_ARG; }
    memset(s, 0, sizeof(*s));
    cv_coin_err_t e = zec(NULL, r, n, s, NULL, NULL);
    if (e != CV_COIN_OK) { s->warning_flags |= CV_WARN_BLIND_SIGN_BLOCKED; }
    return e;
}
static cv_coin_err_t zec_s(const cv_hd_key_t *k, const uint8_t *r, size_t n, uint8_t *o, size_t *l)
{
    cv_clear_sign_summary_t s;
    if (k == NULL || r == NULL || o == NULL || l == NULL) { return CV_COIN_ERR_INVALID_ARG; }
    memset(&s, 0, sizeof(s));
    return zec(k, r, n, &s, o, l);
}
static cv_coin_err_t zec_a(const cv_hd_key_t *k, uint32_t t, char *o, size_t n) { (void)t; return (k != NULL && o != NULL && zec_addr(k, o, n)) ? CV_COIN_OK : CV_COIN_ERR_SIGN_FAIL; }
const cv_coin_adapter_t cv_zec_adapter = { .coin_id = CV_COIN_ID_ZEC, .slip44_coin_type = 133U, .curve = CV_CURVE_SECP256K1, .symbol = "ZEC", .name = "Zcash", .parse_tx = zec_p, .derive_address = zec_a, .sign_tx = zec_s };

/* ------------------------------------------------------------------- Kaspa
 * One input per payment: a Kaspa signature covers only its own input's amount, so with
 * several the computer could misstate the others and burn the difference as fee.
 * u8 kind (0 Schnorr key, 1 ECDSA key, 8 script), 32 or 33 destination, 32 id, u32 number, u64 value, u64 amount, u64 fee.
 * Payment: per output u64 amount, u8 length, script. */
static bool kas_text(uint8_t kind, const uint8_t *id, char *o, size_t n) { return cv_cashaddr("kaspa", kind, id, (kind == 1U) ? 33U : 32U, o, n); }
static bool kas_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t p[33]; return cv_secp_pub(k, p, NULL) && kas_text(0U, p + 1, o, n); }
static size_t kas_script(uint8_t kind, const uint8_t *id, uint8_t o[36])
{
    if (kind == 8U) { o[0] = 0xAAU; o[1] = 32U; memcpy(o + 2, id, 32U); o[34] = 0x87U; return 35U; }
    size_t n = (kind == 1U) ? 33U : 32U;
    o[0] = (uint8_t)n; memcpy(o + 1, id, n); o[n + 1U] = (kind == 1U) ? 0xABU : 0xACU;
    return n + 2U;
}
static void kas_hash(const uint8_t *d, size_t n, uint8_t o[32]) { cv_blake2b_t c; cv_blake2b_init(&c, 32U, "TransactionSigningHash", 22U, NULL); cv_blake2b_update(&c, d, n); cv_blake2b_final(&c, o); }
static void kas_spk(cv_w_t *x, const uint8_t *script, size_t n) { cv_w_le(x, 0U, 2U); cv_w_le(x, n, 8U); cv_w(x, script, n); }
static bool kas_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    uint8_t kind = *cv_rd(r, 1U);
    if (kind != 0U && kind != 1U && kind != 8U) { return false; }
    const uint8_t *to = cv_rd(r, (kind == 1U) ? 33U : 32U), *prev = cv_rd(r, 36U);
    uint64_t have = cv_rd_le(r, 8U), v = cv_rd_le(r, 8U), f = cv_rd_le(r, 8U);
    if (r->bad || have > 2900000000000000000ULL || v > have || f > have - v || (kind == 1U && to[0] != 2U && to[0] != 3U)) { return false; }
    uint64_t change = have - v - f;
    uint8_t own[36], dst[36], b[300], outs[32], h[32];
    size_t on = kas_script(0U, pub + 1, own), dn = kas_script(kind, to, dst);
    cv_w_t x = { b, 0U, sizeof(b), false };
    cv_w_le(&x, v, 8U); kas_spk(&x, dst, dn);
    cv_w_le(w, v, 8U); cv_w8(w, (uint8_t)dn); cv_w(w, dst, dn);
    if (change != 0U) { cv_w_le(&x, change, 8U); kas_spk(&x, own, on); cv_w_le(w, change, 8U); cv_w8(w, (uint8_t)on); cv_w(w, own, on); }
    kas_hash(b, x.n, outs);
    x.n = 0U;
    static const uint8_t zero[32]; static const uint8_t one = 1U;
    cv_w_le(&x, 0U, 2U);                                                       /* version 0 */
    kas_hash(prev, 36U, h); cv_w(&x, h, 32U);
    kas_hash(zero, 8U, h); cv_w(&x, h, 32U);                                   /* sequence 0 */
    kas_hash(&one, 1U, h); cv_w(&x, h, 32U);                                   /* one signature check */
    cv_w(&x, prev, 36U); kas_spk(&x, own, on); cv_w_le(&x, have, 8U); cv_w_le(&x, 0U, 8U); cv_w8(&x, 1U);
    cv_w(&x, outs, 32U); cv_w_le(&x, 0U, 8U); cv_w(&x, zero, 20U); cv_w_le(&x, 0U, 8U); cv_w(&x, zero, 32U); cv_w8(&x, 1U);
    if (x.bad || w->bad) { return false; }
    kas_hash(b, x.n, m->hash);
    m->d = m->hash; m->n = 32U; m->schnorr = true;
    cv_say_net(s, "Kaspa", "KAS");
    return kas_text(kind, to, s->recipient, sizeof(s->recipient)) && cv_say_amount(s, v, 8U, "KAS") && cv_say_fee(s, f, 8U, "KAS", 500000000U);
}
CV_BUILT_COIN(cv_kas_adapter, CV_COIN_ID_KAS, 111111U, CV_CURVE_SECP256K1, "KAS", "Kaspa", kas_build, kas_addr);
