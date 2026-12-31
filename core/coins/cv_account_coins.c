/*
 * Cosmos, NEAR, Aptos, Algorand, Sui, Filecoin, Tezos, Hedera and Polkadot.
 * As in cv_ledger_coins.c, the request holds facts and the device writes the payment.
 * Numbers in requests are little-endian unless noted.
 */
#include "cv_coins_more.h"
#include <stdio.h>
#include <string.h>
#include "sha2.h"
#include "sha3.h"

static void net(cv_clear_sign_summary_t *s, const char *name, const char *unit)
{ snprintf(s->network, sizeof(s->network), "%s", name); snprintf(s->token_symbol, sizeof(s->token_symbol), "%s", unit); }
static bool fee(cv_clear_sign_summary_t *s, uint64_t v, unsigned dec, const char *unit, uint64_t high)
{ if (v > high) { s->warning_flags |= CV_WARN_HIGH_FEE; } return cv_amount(v, dec, unit, s->fee, sizeof(s->fee)); }
static bool amount(cv_clear_sign_summary_t *s, uint64_t v, unsigned dec, const char *unit) { return v != 0U && cv_amount(v, dec, unit, s->amount, sizeof(s->amount)); }
/* a price times a limit, refused instead of wrapping around */
static bool times(uint64_t a, uint64_t b, uint64_t *out) { if (b != 0U && a > UINT64_MAX / b) { return false; } *out = a * b; return true; }
static bool say(cv_msg_t *m, size_t n) { m->d = m->hash; m->n = n; return true; }
static size_t digits(uint64_t v, char out[24]) { int n = snprintf(out, 24U, "%llu", (unsigned long long)v); return (size_t)n; }
static bool reverse16(const uint8_t *le, uint8_t be[16]) { uint8_t any = 0U; for (unsigned i = 0U; i < 16U; i++) { be[i] = le[15U - i]; any |= le[i]; } return any != 0U; }

/* ------------------------------------------------------------------ Cosmos
 * 20 destination, u64 uatom, u64 fee, u64 gas, u64 account number, u64 sequence, u8 length + memo */
static bool atom_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t p[33], h[20]; return cv_secp_pub(k, p, NULL) && cv_hash160(p, 33U, h) && cv_bech32("cosmos", h, 20U, o, n); }
static void coin_pb(cv_w_t *w, unsigned field, uint64_t v)
{
    uint8_t b[48]; char d[24]; cv_w_t c = { b, 0U, sizeof(b), false };
    cv_w_pb(&c, 1U, "uatom", 5U); cv_w_pb(&c, 2U, d, digits(v, d));
    cv_w_pb(w, field, b, c.n);
}
static void any_pb(cv_w_t *w, unsigned field, const char *type, const uint8_t *d, size_t n)
{
    uint8_t b[280]; cv_w_t c = { b, 0U, sizeof(b), false };
    cv_w_pb(&c, 1U, type, strlen(type)); cv_w_pb(&c, 2U, d, n);
    if (c.bad) { w->bad = true; return; }
    cv_w_pb(w, field, b, c.n);
}
static bool atom_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    uint8_t a[220], b[620], own[20]; char from[64];
    const uint8_t *to = cv_rd(r, 20U);
    uint64_t v = cv_rd_le(r, 8U), f = cv_rd_le(r, 8U), gas = cv_rd_le(r, 8U), acct = cv_rd_le(r, 8U), seq = cv_rd_le(r, 8U), len = cv_rd_le(r, 1U);
    if (len > 64U) { return false; }
    const uint8_t *memo = cv_rd(r, (size_t)len);
    if (r->bad || !cv_hash160(pub, 33U, own) || !cv_bech32("cosmos", own, 20U, from, sizeof(from)) || !cv_bech32("cosmos", to, 20U, s->recipient, sizeof(s->recipient))) { return false; }
    cv_w_t x = { a, 0U, sizeof(a), false }, body = { b, 0U, sizeof(b), false };
    cv_w_pb(&x, 1U, from, strlen(from)); cv_w_pb(&x, 2U, s->recipient, strlen(s->recipient)); coin_pb(&x, 3U, v);
    any_pb(&body, 1U, "/cosmos.bank.v1beta1.MsgSend", a, x.n);
    if (len > 0U) { cv_w_pb(&body, 2U, memo, (size_t)len); }
    bool bad = x.bad || body.bad;
    cv_w_pb(w, 1U, b, body.n);
    /* auth: one signer with its key, signing directly, then the fee */
    static const uint8_t direct[4] = { 0x0AU, 0x02U, 0x08U, 0x01U };
    x.n = 0U; cv_w_pb(&x, 1U, pub, 33U);
    uint8_t c[160]; cv_w_t si = { c, 0U, sizeof(c), false };
    any_pb(&si, 1U, "/cosmos.crypto.secp256k1.PubKey", a, x.n);
    cv_w_pb(&si, 2U, direct, 4U); cv_w_pbv(&si, 3U, seq);
    body.n = 0U; cv_w_pb(&body, 1U, c, si.n);
    x.n = 0U; coin_pb(&x, 1U, f); cv_w_pbv(&x, 2U, gas);
    cv_w_pb(&body, 2U, a, x.n);
    cv_w_pb(w, 2U, b, body.n);
    cv_w_pb(w, 3U, "cosmoshub-4", 11U); cv_w_pbv(w, 4U, acct);
    if (bad || x.bad || si.bad || body.bad || w->bad || !cv_sha256(w->p, w->n, m->hash)) { return false; }
    net(s, "Cosmos Hub", "ATOM");
    return say(m, 32U) && amount(s, v, 6U, "ATOM") && fee(s, f, 6U, "ATOM", 1000000U) &&
           ((len > 0U) ? cv_line(s, "Memo: ", memo, (size_t)len) : cv_line(s, "No memo. Exchanges need one.", "", 0U));
}
CV_BUILT_COIN(cv_atom_adapter, CV_COIN_ID_ATOM, 118U, CV_CURVE_SECP256K1, "ATOM", "Cosmos Hub", atom_build, atom_addr);

/* -------------------------------------------------------------------- NEAR
 * u64 nonce, 32 recent block hash, u128 yocto, u8 length + account name */
static bool near_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t p[32]; if (n < 65U || !cv_ed_pub(k, p)) { return false; } cv_hex(p, 32U, o, n); return true; }
static bool near_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    char me[65]; uint8_t be[16];
    uint64_t nonce = cv_rd_le(r, 8U);
    const uint8_t *block = cv_rd(r, 32U), *v = cv_rd(r, 16U);
    uint64_t len = cv_rd_le(r, 1U);
    if (len < 2U || len > 64U) { return false; }
    const uint8_t *to = cv_rd(r, (size_t)len);
    if (r->bad || !reverse16(v, be)) { return false; }
    for (size_t i = 0U; i < len; i++) { uint8_t c = to[i]; if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')) { return false; } }
    cv_hex(pub, 32U, me, sizeof(me));
    cv_w_le(w, 64U, 4U); cv_w(w, me, 64U); cv_w8(w, 0U); cv_w(w, pub, 32U); cv_w_le(w, nonce, 8U);
    cv_w_le(w, len, 4U); cv_w(w, to, (size_t)len); cv_w(w, block, 32U); cv_w_le(w, 1U, 4U); cv_w8(w, 3U); cv_w(w, v, 16U);
    if (w->bad || !cv_sha256(w->p, w->n, m->hash)) { return false; }
    net(s, "NEAR", "NEAR");
    memcpy(s->recipient, to, (size_t)len);
    snprintf(s->fee, sizeof(s->fee), "Set by the network, under 0.01 NEAR");
    return say(m, 32U) && cv_amount_be(be, 16U, 24U, "NEAR", s->amount, sizeof(s->amount));
}
CV_BUILT_COIN(cv_near_adapter, CV_COIN_ID_NEAR, 397U, CV_CURVE_ED25519, "NEAR", "NEAR", near_build, near_addr);

/* ------------------------------------------------------------------- Aptos
 * u8 chain (1 real, 2 test), 32 destination, u64 octas, u64 sequence, u64 gas limit, u64 gas price, u64 expires */
static void hash3(const void *a, size_t an, const void *b, size_t bn, uint8_t out[32])
{ SHA3_CTX c; sha3_256_Init(&c); sha3_Update(&c, a, an); sha3_Update(&c, b, bn); sha3_Final(&c, out); }
static void hex32(const uint8_t a[32], char *o, size_t n) { o[0] = '0'; o[1] = 'x'; cv_hex(a, 32U, o + 2, n - 2U); }
static bool apt_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t p[32], h[32], z = 0U; if (n < 67U || !cv_ed_pub(k, p)) { return false; } hash3(p, 32U, &z, 1U, h); hex32(h, o, n); return true; }
static bool apt_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    uint8_t own[32], z = 0U; uint64_t f;
    uint64_t chain = cv_rd_le(r, 1U); const uint8_t *to = cv_rd(r, 32U);
    uint64_t v = cv_rd_le(r, 8U), seq = cv_rd_le(r, 8U), gas = cv_rd_le(r, 8U), price = cv_rd_le(r, 8U), until = cv_rd_le(r, 8U);
    if (r->bad || (chain != 1U && chain != 2U) || !times(gas, price, &f)) { return false; }
    hash3(pub, 32U, &z, 1U, own);
    static const char dom[] = "APTOS::RawTransaction";
    SHA3_CTX c; uint8_t salt[32];
    sha3_256_Init(&c); sha3_Update(&c, (const uint8_t *)dom, sizeof(dom) - 1U); sha3_Final(&c, salt);
    cv_w(w, salt, 32U);
    cv_w(w, own, 32U); cv_w_le(w, seq, 8U); cv_w8(w, 2U);
    uint8_t one[32]; memset(one, 0, 32U); one[31] = 1U;
    cv_w(w, one, 32U); cv_w8(w, 13U); cv_w(w, "aptos_account", 13U); cv_w8(w, 8U); cv_w(w, "transfer", 8U); cv_w8(w, 0U);
    cv_w8(w, 2U); cv_w8(w, 32U); cv_w(w, to, 32U); cv_w8(w, 8U); cv_w_le(w, v, 8U);
    cv_w_le(w, gas, 8U); cv_w_le(w, price, 8U); cv_w_le(w, until, 8U); cv_w8(w, (uint8_t)chain);
    if (w->bad) { return false; }
    m->d = w->p; m->n = w->n;
    net(s, (chain == 1U) ? "Aptos" : "Aptos (test)", "APT");
    hex32(to, s->recipient, sizeof(s->recipient));
    return amount(s, v, 8U, "APT") && fee(s, f, 8U, "APT at most", 10000000U);
}
CV_BUILT_COIN(cv_apt_adapter, CV_COIN_ID_APT, 637U, CV_CURVE_ED25519, "APT", "Aptos", apt_build, apt_addr);

/* ---------------------------------------------------------------- Algorand
 * u8 test network, 32 destination, u64 microalgos, u64 fee, u64 first round, u64 last round, u8 length + note */
static bool algo_text(const uint8_t k[32], char *o, size_t n)
{
    uint8_t b[36], h[32];
    if (!cv_sha512_256(k, 32U, h)) { return false; }
    memcpy(b, k, 32U); memcpy(b + 32, h + 28, 4U);
    return cv_base32("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", b, 36U, o, n);
}
static bool algo_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t p[32]; return cv_ed_pub(k, p) && algo_text(p, o, n); }
static void mp_key(cv_w_t *w, const char *k) { size_t n = strlen(k); cv_w8(w, (uint8_t)(0xA0U | n)); cv_w(w, k, n); }
static void mp_num(cv_w_t *w, const char *k, uint64_t v)
{
    mp_key(w, k);
    if (v < 0x80U) { cv_w8(w, (uint8_t)v); } else if (v <= 0xFFU) { cv_w8(w, 0xCCU); cv_w8(w, (uint8_t)v); } else if (v <= 0xFFFFU) { cv_w8(w, 0xCDU); cv_w_be(w, v, 2U); }
    else if (v <= 0xFFFFFFFFU) { cv_w8(w, 0xCEU); cv_w_be(w, v, 4U); } else { cv_w8(w, 0xCFU); cv_w_be(w, v, 8U); }
}
static void mp_bin(cv_w_t *w, const char *k, const uint8_t *d, size_t n) { mp_key(w, k); cv_w8(w, 0xC4U); cv_w8(w, (uint8_t)n); cv_w(w, d, n); }
static bool algo_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    static const uint8_t gen[2][32] = {
        { 0xc0,0x61,0xc4,0xd8,0xfc,0x1d,0xbd,0xde,0xd2,0xd7,0x60,0x4b,0xe4,0x56,0x8e,0x3f,0x6d,0x04,0x19,0x87,0xac,0x37,0xbd,0xe4,0xb6,0x20,0xb5,0xab,0x39,0x24,0x8a,0xdf },
        { 0x48,0x63,0xb5,0x18,0xa4,0xb3,0xc8,0x4e,0xc8,0x10,0xf2,0x2d,0x4f,0x10,0x81,0xcb,0x0f,0x71,0xf0,0x59,0xa7,0xac,0x20,0xde,0xc6,0x2f,0x7f,0x70,0xe5,0x09,0x3a,0x22 } };
    uint64_t test = cv_rd_le(r, 1U); const uint8_t *to = cv_rd(r, 32U);
    uint64_t v = cv_rd_le(r, 8U), f = cv_rd_le(r, 8U), first = cv_rd_le(r, 8U), last = cv_rd_le(r, 8U), len = cv_rd_le(r, 1U);
    if (len > 64U) { return false; }
    const uint8_t *note = cv_rd(r, (size_t)len);
    if (r->bad || test > 1U || v == 0U || f == 0U || first == 0U || last < first) { return false; }
    cv_w(w, "TX", 2U); cv_w8(w, (len > 0U) ? 0x89U : 0x88U);
    mp_num(w, "amt", v); mp_num(w, "fee", f); mp_num(w, "fv", first); mp_bin(w, "gh", gen[test], 32U); mp_num(w, "lv", last);
    if (len > 0U) { mp_bin(w, "note", note, (size_t)len); }
    mp_bin(w, "rcv", to, 32U); mp_bin(w, "snd", pub, 32U); mp_key(w, "type"); mp_key(w, "pay");
    if (w->bad) { return false; }
    m->d = w->p; m->n = w->n;
    net(s, (test == 0U) ? "Algorand" : "Algorand (test)", "ALGO");
    return algo_text(to, s->recipient, sizeof(s->recipient)) && amount(s, v, 6U, "ALGO") && fee(s, f, 6U, "ALGO", 1000000U) && (len == 0U || cv_line(s, "Note: ", note, (size_t)len));
}
CV_BUILT_COIN(cv_algo_adapter, CV_COIN_ID_ALGO, 283U, CV_CURVE_ED25519, "ALGO", "Algorand", algo_build, algo_addr);

/* --------------------------------------------------------------------- Sui
 * 32 destination, u64 mist, u64 gas price, u64 gas budget, u8 coins (1..12), each 32 id, u64 version, 32 digest.
 * The amount is split off our own coins, which also pay the fee. */
static void sui_id(const uint8_t *pub, uint8_t out[32]) { uint8_t b[33]; b[0] = 0U; memcpy(b + 1, pub, 32U); cv_blake2b(b, 33U, out, 32U); }
static bool sui_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t p[32], h[32]; if (n < 67U || !cv_ed_pub(k, p)) { return false; } sui_id(p, h); hex32(h, o, n); return true; }
static bool sui_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    uint8_t own[32];
    const uint8_t *to = cv_rd(r, 32U);
    uint64_t v = cv_rd_le(r, 8U), price = cv_rd_le(r, 8U), budget = cv_rd_le(r, 8U), n = cv_rd_le(r, 1U);
    if (r->bad || n == 0U || n > 12U) { return false; }
    sui_id(pub, own);
    static const uint8_t cmds[17] = { 2U, 2U, 0U, 1U, 1U, 0U, 0U, 1U, 1U, 3U, 0U, 0U, 0U, 0U, 1U, 1U, 0U };
    cv_w_le(w, 0U, 3U);                                /* what is signed: a transaction, version 0, for Sui */
    cv_w8(w, 0U); cv_w8(w, 0U);
    cv_w8(w, 2U); cv_w8(w, 0U); cv_w8(w, 8U); cv_w_le(w, v, 8U); cv_w8(w, 0U); cv_w8(w, 32U); cv_w(w, to, 32U);
    cv_w(w, cmds, sizeof(cmds));                       /* split input 0 off the gas coin, send the piece to input 1 */
    cv_w(w, own, 32U);
    cv_w8(w, (uint8_t)n);
    for (uint64_t i = 0U; i < n; i++) { cv_w(w, cv_rd(r, 32U), 32U); cv_w_le(w, cv_rd_le(r, 8U), 8U); cv_w8(w, 32U); cv_w(w, cv_rd(r, 32U), 32U); }
    cv_w(w, own, 32U); cv_w_le(w, price, 8U); cv_w_le(w, budget, 8U); cv_w8(w, 0U);
    if (r->bad || w->bad) { return false; }
    cv_blake2b(w->p, w->n, m->hash, 32U);
    net(s, "Sui", "SUI");
    hex32(to, s->recipient, sizeof(s->recipient));
    return say(m, 32U) && amount(s, v, 9U, "SUI") && fee(s, budget, 9U, "SUI at most", 100000000U);
}
CV_BUILT_COIN(cv_sui_adapter, CV_COIN_ID_SUI, 784U, CV_CURVE_ED25519, "SUI", "Sui", sui_build, sui_addr);

/* ---------------------------------------------------------------- Filecoin
 * u8 length + destination (kind and payload), u64 nonce, u128 atto, u64 gas limit, u64 fee cap, u64 premium */
static bool fil_text(const uint8_t *a, size_t n, char *o, size_t max)
{
    uint8_t b[53], sum[4];
    const char *head;
    size_t skip = 1U;
    if ((a[0] == 1U || a[0] == 2U) && n == 21U) { head = (a[0] == 1U) ? "f1" : "f2"; }
    else if (a[0] == 3U && n == 49U) { head = "f3"; }
    else if (a[0] == 4U && a[1] == 10U && n == 22U) { head = "f410f"; skip = 2U; }     /* Ethereum-style */
    else { return false; }
    cv_blake2b(a, n, sum, 4U);
    memcpy(b, a + skip, n - skip); memcpy(b + n - skip, sum, 4U);
    size_t h = strlen(head);
    memcpy(o, head, h);
    return cv_base32("abcdefghijklmnopqrstuvwxyz234567", b, n - skip + 4U, o + h, max - h);
}
static bool fil_own(const uint8_t *pub, uint8_t a[21])
{ uint8_t f[65]; a[0] = 1U; memset(a + 1, 0, 20U); if (pub[0] == 0U) { return true; } if (!cv_secp_expand(pub, f)) { return false; } cv_blake2b(f, 65U, a + 1, 20U); return true; }
static bool fil_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t p[33], a[21]; return cv_secp_pub(k, p, NULL) && fil_own(p, a) && fil_text(a, 21U, o, n); }
static void cbor(cv_w_t *w, uint8_t major, uint64_t v)
{
    if (v < 24U) { cv_w8(w, (uint8_t)(major | v)); } else if (v <= 0xFFU) { cv_w8(w, major | 24U); cv_w8(w, (uint8_t)v); } else if (v <= 0xFFFFU) { cv_w8(w, major | 25U); cv_w_be(w, v, 2U); }
    else if (v <= 0xFFFFFFFFU) { cv_w8(w, major | 26U); cv_w_be(w, v, 4U); } else { cv_w8(w, major | 27U); cv_w_be(w, v, 8U); }
}
static void fil_big(cv_w_t *w, const uint8_t *be, size_t n)
{ while (n > 0U && *be == 0U) { be++; n--; } if (n == 0U) { cbor(w, 0x40U, 0U); return; } cbor(w, 0x40U, n + 1U); cv_w8(w, 0U); cv_w(w, be, n); }
static void fil_num(cv_w_t *w, uint64_t v) { uint8_t b[8]; for (unsigned i = 0U; i < 8U; i++) { b[i] = (uint8_t)(v >> (56U - (8U * i))); } fil_big(w, b, 8U); }
static bool fil_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    uint8_t own[21], be[16], cid[38] = { 0x01U, 0x71U, 0xA0U, 0xE4U, 0x02U, 0x20U }; uint64_t f;
    uint64_t len = cv_rd_le(r, 1U);
    if (len < 21U || len > 49U) { return false; }
    const uint8_t *to = cv_rd(r, (size_t)len);
    uint64_t nonce = cv_rd_le(r, 8U); const uint8_t *v = cv_rd(r, 16U);
    uint64_t gas = cv_rd_le(r, 8U), cap = cv_rd_le(r, 8U), tip = cv_rd_le(r, 8U);
    if (r->bad || !reverse16(v, be) || tip > cap || gas > INT64_MAX || !times(gas, cap, &f) || !fil_own(pub, own) || !fil_text(to, (size_t)len, s->recipient, sizeof(s->recipient))) { return false; }
    cv_w8(w, 0x8AU); cbor(w, 0U, 0U); cbor(w, 0x40U, len); cv_w(w, to, (size_t)len); cbor(w, 0x40U, 21U); cv_w(w, own, 21U);
    cbor(w, 0U, nonce); fil_big(w, be, 16U); cbor(w, 0U, gas); fil_num(w, cap); fil_num(w, tip); cbor(w, 0U, 0U); cbor(w, 0x40U, 0U);
    if (w->bad) { return false; }
    cv_blake2b(w->p, w->n, cid + 6, 32U);
    cv_blake2b(cid, 38U, m->hash, 32U);
    net(s, "Filecoin", "FIL");
    return say(m, 32U) && cv_amount_be(be, 16U, 18U, "FIL", s->amount, sizeof(s->amount)) && fee(s, f, 18U, "FIL at most", 100000000000000000ULL);
}
CV_BUILT_COIN(cv_fil_adapter, CV_COIN_ID_FIL, 461U, CV_CURVE_SECP256K1, "FIL", "Filecoin", fil_build, fil_addr);

/* ------------------------------------------------------------------- Tezos
 * 32 recent block, u8 reveal our key first, u64 reveal fee, u64 reveal gas, u64 counter, u64 fee, u64 gas,
 * u64 storage, u64 mutez, 22 destination */
static bool xtz_text(const uint8_t d[22], char *o, size_t n)
{
    static const uint8_t P[5][3] = { { 6U, 161U, 159U }, { 6U, 161U, 161U }, { 6U, 161U, 164U }, { 6U, 161U, 166U }, { 2U, 90U, 121U } };
    if (d[0] == 0U && d[1] <= 3U) { return cv_base58check(cv_b58_btc, P[d[1]], 3U, d + 2, 20U, o, n); }
    return d[0] == 1U && d[21] == 0U && cv_base58check(cv_b58_btc, P[4], 3U, d + 1, 20U, o, n);
}
static bool xtz_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t p[32], d[22] = { 0U }; if (!cv_ed_pub(k, p)) { return false; } cv_blake2b(p, 32U, d + 2, 20U); return xtz_text(d, o, n); }
static bool xtz_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    uint8_t own[21];
    const uint8_t *block = cv_rd(r, 32U);
    uint64_t reveal = cv_rd_le(r, 1U), rfee = cv_rd_le(r, 8U), rgas = cv_rd_le(r, 8U), n = cv_rd_le(r, 8U), f = cv_rd_le(r, 8U), gas = cv_rd_le(r, 8U), store = cv_rd_le(r, 8U), v = cv_rd_le(r, 8U);
    const uint8_t *to = cv_rd(r, 22U);
    if (r->bad || reveal > 1U || rfee > INT64_MAX || f > INT64_MAX || (reveal == 0U && (rfee != 0U || rgas != 0U)) || store > 1000U) { return false; }
    own[0] = 0U; cv_blake2b(pub, 32U, own + 1, 20U);
    cv_w8(w, 3U); cv_w(w, block, 32U);
    if (reveal == 1U) {
        cv_w8(w, 0x6BU); cv_w(w, own, 21U); cv_w_varint(w, rfee); cv_w_varint(w, n++); cv_w_varint(w, rgas); cv_w_varint(w, 0U);
        cv_w8(w, 0U); cv_w(w, pub, 32U); cv_w8(w, 0U);
    }
    cv_w8(w, 0x6CU); cv_w(w, own, 21U); cv_w_varint(w, f); cv_w_varint(w, n); cv_w_varint(w, gas); cv_w_varint(w, store); cv_w_varint(w, v); cv_w(w, to, 22U); cv_w8(w, 0U);
    if (w->bad) { return false; }
    cv_blake2b(w->p, w->n, m->hash, 32U);
    net(s, "Tezos", "XTZ");
    if (store > 0U && !cv_line(s, "New account: about 0.065 XTZ more is burned", "", 0U)) { return false; }
    return say(m, 32U) && xtz_text(to, s->recipient, sizeof(s->recipient)) && amount(s, v, 6U, "XTZ") && fee(s, f + rfee, 6U, "XTZ", 500000U);
}
CV_BUILT_COIN(cv_xtz_adapter, CV_COIN_ID_XTZ, 1729U, CV_CURVE_ED25519, "XTZ", "Tezos", xtz_build, xtz_addr);

/* ------------------------------------------------------------------ Hedera
 * u64 our account, u64 destination, u64 tinybars, u64 node, u64 seconds, u32 nanos, u64 most fee, u8 length + memo */
static bool hbar_addr(const cv_hd_key_t *k, char *o, size_t n) { return cv_eth_text(k, o, n); }
static void acct_pb(cv_w_t *w, unsigned field, uint64_t id) { uint8_t b[12]; cv_w_t c = { b, 0U, sizeof(b), false }; cv_w_pbv(&c, 3U, id); cv_w_pb(w, field, b, c.n); }
static bool hbar_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    (void)pub;
    uint8_t a[90], b[60];
    uint64_t me = cv_rd_le(r, 8U), to = cv_rd_le(r, 8U), v = cv_rd_le(r, 8U), node = cv_rd_le(r, 8U), sec = cv_rd_le(r, 8U), nano = cv_rd_le(r, 4U), f = cv_rd_le(r, 8U), len = cv_rd_le(r, 1U);
    if (len > 64U) { return false; }
    const uint8_t *memo = cv_rd(r, (size_t)len);
    if (r->bad || me == 0U || to == 0U || me == to || node == 0U || me > INT64_MAX || to > INT64_MAX || node > INT64_MAX || sec > INT64_MAX || f > INT64_MAX || v == 0U || v > INT64_MAX / 2 || nano > 999999999U) { return false; }
    cv_w_t x = { a, 0U, sizeof(a), false }, y = { b, 0U, sizeof(b), false };
    cv_w_pbv(&y, 1U, sec); cv_w_pbv(&y, 2U, nano);
    cv_w_pb(&x, 1U, b, y.n); acct_pb(&x, 2U, me);
    cv_w_pb(w, 1U, a, x.n); acct_pb(w, 2U, node); cv_w_pbv(w, 3U, f);
    static const uint8_t two_minutes[2] = { 0x08U, 0x78U };
    cv_w_pb(w, 4U, two_minutes, 2U);
    if (len > 0U) { cv_w_pb(w, 6U, memo, (size_t)len); }
    x.n = 0U;
    y.n = 0U; acct_pb(&y, 1U, me); cv_w_pbv(&y, 2U, (v * 2U) - 1U); cv_w_pb(&x, 1U, b, y.n);      /* out of ours, signed numbers */
    y.n = 0U; acct_pb(&y, 1U, to); cv_w_pbv(&y, 2U, v * 2U); cv_w_pb(&x, 1U, b, y.n);
    uint8_t c[100]; cv_w_t z = { c, 0U, sizeof(c), false };
    cv_w_pb(&z, 1U, a, x.n); cv_w_pb(w, 14U, c, z.n);
    if (x.bad || y.bad || z.bad || w->bad) { return false; }
    cv_keccak256(w->p, w->n, m->hash);
    net(s, "Hedera", "HBAR");
    snprintf(s->recipient, sizeof(s->recipient), "0.0.%llu", (unsigned long long)to);
    return say(m, 32U) && amount(s, v, 8U, "HBAR") && fee(s, f, 8U, "HBAR at most", 200000000U) &&
           ((len > 0U) ? cv_line(s, "Memo: ", memo, (size_t)len) : cv_line(s, "No memo. Exchanges need one.", "", 0U));
}
CV_BUILT_COIN(cv_hbar_adapter, CV_COIN_ID_HBAR, 3030U, CV_CURVE_SECP256K1, "HBAR", "Hedera", hbar_build, hbar_addr);

/* ---------------------------------------------------------------- Polkadot
 * On Asset Hub, where DOT balances live since November 2025.
 * 32 destination, u64 planck, 2 validity, u32 nonce, u32 runtime version, u32 transaction version, 32 checkpoint block */
static bool dot_text(const uint8_t k[32], char *o, size_t n)
{
    uint8_t b[7 + 33], h[64];
    memcpy(b, "SS58PRE", 7U); b[7] = 0U; memcpy(b + 8, k, 32U);
    cv_blake2b(b, 40U, h, 64U);
    memmove(b, b + 7, 33U); b[33] = h[0]; b[34] = h[1];
    return cv_base58_with(cv_b58_btc, b, 35U, o, n);
}
static bool dot_addr(const cv_hd_key_t *k, char *o, size_t n) { uint8_t p[32]; return cv_ed_pub(k, p) && dot_text(p, o, n); }
static void scale(cv_w_t *w, uint64_t v)
{
    if (v < 64U) { cv_w8(w, (uint8_t)(v << 2)); } else if (v < 16384U) { cv_w_le(w, (v << 2) | 1U, 2U); } else if (v < 1073741824U) { cv_w_le(w, (v << 2) | 2U, 4U); }
    else { unsigned n = 4U; while (n < 8U && (v >> (8U * n)) != 0U) { n++; } cv_w8(w, (uint8_t)(((n - 4U) << 2) | 3U)); cv_w_le(w, v, n); }
}
static bool dot_build(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s)
{
    (void)pub;
    static const uint8_t genesis[32] = { 0x68,0xd5,0x6f,0x15,0xf8,0x5d,0x31,0x36,0x97,0x0e,0xc1,0x69,0x46,0x04,0x0b,0xc1,0x75,0x26,0x54,0xe9,0x06,0x14,0x7f,0x7e,0x43,0xe9,0xd5,0x39,0xd7,0xc3,0xde,0x2f };
    const uint8_t *to = cv_rd(r, 32U); uint64_t v = cv_rd_le(r, 8U); const uint8_t *era = cv_rd(r, 2U);
    uint64_t nonce = cv_rd_le(r, 4U), spec = cv_rd_le(r, 4U), ver = cv_rd_le(r, 4U); const uint8_t *block = cv_rd(r, 32U);
    if (r->bad || era[0] == 0U) { return false; }      /* must expire */
    cv_w8(w, 10U); cv_w8(w, 3U); cv_w8(w, 0U); cv_w(w, to, 32U); scale(w, v);      /* Balances.transfer_keep_alive */
    cv_w(w, era, 2U); scale(w, nonce); cv_w8(w, 0U); cv_w8(w, 0U); cv_w8(w, 0U);   /* no tip, fee in DOT, no metadata check */
    cv_w_le(w, spec, 4U); cv_w_le(w, ver, 4U); cv_w(w, genesis, 32U); cv_w(w, block, 32U); cv_w8(w, 0U);
    if (w->bad) { return false; }
    m->d = w->p; m->n = w->n;
    net(s, "Polkadot Asset Hub", "DOT");
    snprintf(s->fee, sizeof(s->fee), "Set by the network, under 0.1 DOT");
    return dot_text(to, s->recipient, sizeof(s->recipient)) && amount(s, v, 10U, "DOT");
}
CV_BUILT_COIN(cv_dot_adapter, CV_COIN_ID_DOT, 354U, CV_CURVE_ED25519, "DOT", "Polkadot", dot_build, dot_addr);
