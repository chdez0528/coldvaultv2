#include "cv_coin_util.h"
#include <stdio.h>
#include <string.h>
#include "sha2.h"
#include "mbedtls/ripemd160.h"
#include "mbedtls/sha256.h"
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_recovery.h>
#include <secp256k1_schnorrsig.h>
#include <sodium.h>

/* ---------------------------------------------------------- read and write */
const uint8_t *cv_rd(cv_rd_t *r, size_t n)
{
    static const uint8_t zero[64];
    if (r->bad || n > r->n) { r->bad = true; return zero; }    /* no field is longer than 64 without its own check */
    const uint8_t *p = r->p;
    r->p += n; r->n -= n;
    return p;
}
uint64_t cv_rd_le(cv_rd_t *r, unsigned bytes)
{
    const uint8_t *p = cv_rd(r, bytes);
    uint64_t v = 0U;
    for (unsigned i = bytes; i > 0U; i--) { v = (v << 8) | p[i - 1U]; }
    return v;
}
bool cv_rd_end(const cv_rd_t *r) { return !r->bad && r->n == 0U; }

void cv_w(cv_w_t *w, const void *d, size_t n)
{
    if (w->bad || n > w->max - w->n) { w->bad = true; return; }
    if (n > 0U) { memcpy(w->p + w->n, d, n); }
    w->n += n;
}
void cv_w8(cv_w_t *w, uint8_t v) { cv_w(w, &v, 1U); }
void cv_w_be(cv_w_t *w, uint64_t v, unsigned bytes) { for (unsigned i = bytes; i > 0U; i--) { cv_w8(w, (uint8_t)((i > 8U) ? 0U : v >> (8U * (i - 1U)))); } }
void cv_w_le(cv_w_t *w, uint64_t v, unsigned bytes) { for (unsigned i = 0U; i < bytes; i++) { cv_w8(w, (uint8_t)((i >= 8U) ? 0U : v >> (8U * i))); } }
void cv_w_varint(cv_w_t *w, uint64_t v) { for (; v >= 0x80U; v >>= 7) { cv_w8(w, (uint8_t)(v | 0x80U)); } cv_w8(w, (uint8_t)v); }
void cv_w_pb(cv_w_t *w, unsigned field, const void *d, size_t n) { cv_w_varint(w, (field << 3) | 2U); cv_w_varint(w, n); cv_w(w, d, n); }
void cv_w_pbv(cv_w_t *w, unsigned field, uint64_t v) { if (v != 0U) { cv_w_varint(w, field << 3); cv_w_varint(w, v); } }

/* ------------------------------------------------------------------ hashes */
static const uint64_t B2_IV[8] = { 0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL };
static uint64_t ror(uint64_t x, unsigned n) { return (x >> n) | (x << (64U - n)); }
static uint64_t load64(const uint8_t *p) { uint64_t v = 0U; for (unsigned i = 8U; i > 0U; i--) { v = (v << 8) | p[i - 1U]; } return v; }
static void b2_block(cv_blake2b_t *c, bool last)
{
    static const uint8_t S[10][16] = {
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
        { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 }, { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
        { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 }, { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
        { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 }, { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
        { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 }, { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 } };
    static const uint8_t I[8][4] = { { 0, 4, 8, 12 }, { 1, 5, 9, 13 }, { 2, 6, 10, 14 }, { 3, 7, 11, 15 }, { 0, 5, 10, 15 }, { 1, 6, 11, 12 }, { 2, 7, 8, 13 }, { 3, 4, 9, 14 } };
    uint64_t v[16], m[16];
    for (unsigned i = 0U; i < 8U; i++) { v[i] = c->h[i]; v[i + 8U] = B2_IV[i]; }
    for (unsigned i = 0U; i < 16U; i++) { m[i] = load64(c->b + (8U * i)); }
    v[12] ^= c->t;
    if (last) { v[14] = ~v[14]; }
    for (unsigned r = 0U; r < 12U; r++) {
        for (unsigned g = 0U; g < 8U; g++) {
            uint64_t *A = &v[I[g][0]], *B = &v[I[g][1]], *C = &v[I[g][2]], *D = &v[I[g][3]];
            *A += *B + m[S[r % 10U][2U * g]]; *D = ror(*D ^ *A, 32U); *C += *D; *B = ror(*B ^ *C, 24U);
            *A += *B + m[S[r % 10U][(2U * g) + 1U]]; *D = ror(*D ^ *A, 16U); *C += *D; *B = ror(*B ^ *C, 63U);
        }
    }
    for (unsigned i = 0U; i < 8U; i++) { c->h[i] ^= v[i] ^ v[i + 8U]; }
}
void cv_blake2b_init(cv_blake2b_t *c, size_t out, const void *key, size_t keylen, const char *personal)
{
    memset(c, 0, sizeof(*c));
    memcpy(c->h, B2_IV, sizeof(c->h));
    c->out = out;
    c->h[0] ^= 0x01010000U ^ ((uint64_t)keylen << 8) ^ out;
    if (personal != NULL) { c->h[6] ^= load64((const uint8_t *)personal); c->h[7] ^= load64((const uint8_t *)personal + 8); }
    if (keylen > 0U) { memcpy(c->b, key, keylen); c->n = 128U; }
}
void cv_blake2b_update(cv_blake2b_t *c, const void *d, size_t n)
{
    const uint8_t *p = d;
    while (n > 0U) {
        if (c->n == 128U) { c->t += 128U; b2_block(c, false); c->n = 0U; }
        size_t k = (n < 128U - c->n) ? n : 128U - c->n;
        memcpy(c->b + c->n, p, k);
        c->n += k; p += k; n -= k;
    }
}
void cv_blake2b_final(cv_blake2b_t *c, uint8_t *out)
{
    c->t += c->n;
    memset(c->b + c->n, 0, 128U - c->n);
    b2_block(c, true);
    for (size_t i = 0U; i < c->out; i++) { out[i] = (uint8_t)(c->h[i / 8U] >> (8U * (i % 8U))); }
}
void cv_blake2b(const void *d, size_t n, uint8_t *out, size_t outlen)
{
    cv_blake2b_t c;
    cv_blake2b_init(&c, outlen, NULL, 0U, NULL);
    cv_blake2b_update(&c, d, n);
    cv_blake2b_final(&c, out);
}
bool cv_sha256(const void *d, size_t n, uint8_t out[32]) { return mbedtls_sha256(d, n, out, 0) == 0; }
bool cv_sha256d(const void *d, size_t n, uint8_t out[32]) { return cv_sha256(d, n, out) && cv_sha256(out, 32U, out); }
bool cv_sha512_256(const uint8_t *d, size_t n, uint8_t out[32])
{
    static const uint64_t IV[8] = { 0x22312194fc2bf72cULL, 0x9f555fa3c84c64c2ULL, 0x2393b86b6f53b151ULL, 0x963877195940eabdULL, 0x96283ee2a88effe3ULL, 0xbe5e1e2553863992ULL, 0x2b0199fc2c85b8aaULL, 0x0eb72ddc81c52ca2ULL };
    uint64_t b[16], h[8];
    if (n > 111U) { return false; }                    /* one block is enough for an address */
    for (unsigned i = 0U; i < 16U; i++) {
        b[i] = (i == 15U) ? (uint64_t)n * 8U : 0U;
        for (unsigned j = 0U; j < 8U; j++) { size_t k = (8U * i) + j; b[i] |= (uint64_t)((k < n) ? d[k] : ((k == n) ? 0x80U : 0U)) << (56U - (8U * j)); }
    }
    sha512_Transform(IV, b, h);
    for (unsigned i = 0U; i < 32U; i++) { out[i] = (uint8_t)(h[i / 8U] >> (56U - (8U * (i % 8U)))); }
    return true;
}
bool cv_hash160(const void *d, size_t n, uint8_t out[20]) { uint8_t h[32]; return cv_sha256(d, n, h) && mbedtls_ripemd160(h, 32U, out) == 0; }
uint16_t cv_crc16(const uint8_t *d, size_t n)
{
    uint32_t c = 0U;
    for (size_t i = 0U; i < n; i++) {
        c ^= (uint32_t)d[i] << 8;
        for (unsigned b = 0U; b < 8U; b++) { c = ((c & 0x8000U) != 0U) ? ((c << 1) ^ 0x1021U) : (c << 1); }
    }
    return (uint16_t)c;
}

/* -------------------------------------------------------------------- text */
const char cv_b58_btc[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
bool cv_base58_with(const char *alphabet, const uint8_t *in, size_t n, char *out, size_t max)
{
    uint8_t d[64];                                     /* base 58 digits, lowest first */
    size_t len = 0U, zeros = 0U;
    if (n > 40U) { return false; }
    while (zeros < n && in[zeros] == 0U) { zeros++; }
    for (size_t i = zeros; i < n; i++) {
        uint32_t carry = in[i];
        for (size_t j = 0U; j < len || carry != 0U; j++) {
            if (j == len) { d[len++] = 0U; }
            carry += (uint32_t)d[j] << 8;
            d[j] = (uint8_t)(carry % 58U);
            carry /= 58U;
        }
    }
    if (zeros + len + 1U > max) { return false; }
    for (size_t i = 0U; i < zeros; i++) { out[i] = alphabet[0]; }
    for (size_t i = 0U; i < len; i++) { out[zeros + i] = alphabet[d[len - 1U - i]]; }
    out[zeros + len] = '\0';
    return true;
}
bool cv_base58check(const char *alphabet, const uint8_t *prefix, size_t pn, const uint8_t *body, size_t n, char *out, size_t max)
{
    uint8_t b[40], h[32];
    if (pn + n + 4U > sizeof(b)) { return false; }
    memcpy(b, prefix, pn);
    memcpy(b + pn, body, n);
    if (!cv_sha256d(b, pn + n, h)) { return false; }
    memcpy(b + pn + n, h, 4U);
    return cv_base58_with(alphabet, b, pn + n + 4U, out, max);
}
bool cv_base32(const char *alphabet, const uint8_t *in, size_t n, char *out, size_t max)
{
    uint32_t acc = 0U;
    unsigned bits = 0U;
    size_t o = 0U;
    if ((((n * 8U) + 4U) / 5U) + 1U > max) { return false; }
    for (size_t i = 0U; i < n; i++) {
        acc = (acc << 8) | in[i];
        for (bits += 8U; bits >= 5U; ) { bits -= 5U; out[o++] = alphabet[(acc >> bits) & 31U]; }
    }
    if (bits > 0U) { out[o++] = alphabet[(acc << (5U - bits)) & 31U]; }
    out[o] = '\0';
    return true;
}
static const char BECH[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static uint32_t bech_step(uint32_t c, uint8_t v)
{
    static const uint32_t G[5] = { 0x3b6a57b2U, 0x26508e6dU, 0x1ea119faU, 0x3d4233ddU, 0x2a1462b3U };
    uint32_t t = c >> 25;
    c = ((c & 0x1ffffffU) << 5) ^ v;
    for (unsigned i = 0U; i < 5U; i++) { if (((t >> i) & 1U) != 0U) { c ^= G[i]; } }
    return c;
}
/* Bech32 around plain bytes (Cosmos, Cardano), without a witness version. */
bool cv_bech32(const char *hrp, const uint8_t *in, size_t n, char *out, size_t max)
{
    size_t h = strlen(hrp), len = ((n * 8U) + 4U) / 5U;
    if (h + 1U + len + 7U > max) { return false; }
    memcpy(out, hrp, h);
    out[h] = '1';
    if (!cv_base32(BECH, in, n, out + h + 1U, max - h - 1U)) { return false; }
    uint32_t c = 1U;
    for (size_t i = 0U; i < h; i++) { c = bech_step(c, (uint8_t)((uint8_t)hrp[i] >> 5)); }
    c = bech_step(c, 0U);
    for (size_t i = 0U; i < h; i++) { c = bech_step(c, (uint8_t)((uint8_t)hrp[i] & 31U)); }
    char *d = out + h + 1U;
    for (size_t i = 0U; i < len; i++) { c = bech_step(c, (uint8_t)(strchr(BECH, d[i]) - BECH)); }
    for (unsigned i = 0U; i < 6U; i++) { c = bech_step(c, 0U); }
    c ^= 1U;
    for (unsigned i = 0U; i < 6U; i++) { d[len + i] = BECH[(c >> (5U * (5U - i))) & 31U]; }
    d[len + 6U] = '\0';
    return true;
}
/* Bitcoin Cash and Kaspa: prefix, colon, version byte and hash, 40-bit checksum. */
static uint64_t cash_step(uint64_t c, uint8_t v)
{
    static const uint64_t G[5] = { 0x98f2bc8e61ULL, 0x79b76d99e2ULL, 0xf33e5fb3c4ULL, 0xae2eabe2a8ULL, 0x1e4f43e470ULL };
    uint64_t t = c >> 35;
    c = ((c & 0x07ffffffffULL) << 5) ^ v;
    for (unsigned i = 0U; i < 5U; i++) { if (((t >> i) & 1U) != 0U) { c ^= G[i]; } }
    return c;
}
bool cv_cashaddr(const char *hrp, uint8_t version, const uint8_t *in, size_t n, char *out, size_t max)
{
    uint8_t b[34];
    size_t h = strlen(hrp), len = (((n + 1U) * 8U) + 4U) / 5U;
    if (n > 33U || h + 1U + len + 9U > max) { return false; }
    b[0] = version;
    memcpy(b + 1, in, n);
    memcpy(out, hrp, h);
    out[h] = ':';
    char *d = out + h + 1U;
    if (!cv_base32(BECH, b, n + 1U, d, max - h - 1U)) { return false; }
    uint64_t c = 1U;
    for (size_t i = 0U; i < h; i++) { c = cash_step(c, (uint8_t)((uint8_t)hrp[i] & 31U)); }
    c = cash_step(c, 0U);
    for (size_t i = 0U; i < len; i++) { c = cash_step(c, (uint8_t)(strchr(BECH, d[i]) - BECH)); }
    for (unsigned i = 0U; i < 8U; i++) { c = cash_step(c, 0U); }
    c ^= 1U;
    for (unsigned i = 0U; i < 8U; i++) { d[len + i] = BECH[(c >> (5U * (7U - i))) & 31U]; }
    d[len + 8U] = '\0';
    return true;
}
void cv_hex(const uint8_t *in, size_t n, char *out, size_t max)
{
    static const char H[] = "0123456789abcdef";
    size_t o = 0U;
    for (size_t i = 0U; i < n && o + 3U <= max; i++) { out[o++] = H[in[i] >> 4]; out[o++] = H[in[i] & 15U]; }
    if (max > 0U) { out[o] = '\0'; }
}
bool cv_amount_be(const uint8_t *be, size_t n, unsigned decimals, const char *unit, char *out, size_t max)
{
    uint8_t t[32];
    char rev[100];
    size_t len = 0U;
    if (n > sizeof(t) || decimals > 30U) { return false; }
    memcpy(t, be, n);
    bool dot = decimals > 0U;
    for (bool more = true; more || len <= decimals; ) {
        uint32_t rem = 0U;
        more = false;
        for (size_t i = 0U; i < n; i++) { uint32_t c = (rem << 8) | t[i]; t[i] = (uint8_t)(c / 10U); rem = c % 10U; more = more || t[i] != 0U; }
        rev[len++] = (char)('0' + rem);
        if (decimals > 0U && len == decimals) { rev[len++] = '.'; decimals = 0U; more = true; }     /* one more digit follows */
    }
    size_t from = 0U;
    if (dot) { while (rev[from] == '0' && rev[from + 1U] != '.') { from++; } }     /* 1000.0, not 18 zeros */
    size_t u = strlen(unit), k = len - from;
    if (k + 1U + u + 1U > max) { return false; }
    for (size_t i = 0U; i < k; i++) { out[i] = rev[len - 1U - i]; }
    out[k] = ' ';
    memcpy(out + k + 1U, unit, u + 1U);
    return true;
}
bool cv_amount(uint64_t v, unsigned decimals, const char *unit, char *out, size_t max)
{
    uint8_t b[8];
    for (unsigned i = 0U; i < 8U; i++) { b[i] = (uint8_t)(v >> (56U - (8U * i))); }
    return cv_amount_be(b, 8U, decimals, unit, out, max);
}
bool cv_plain(const uint8_t *d, size_t n) { for (size_t i = 0U; i < n; i++) { if (d[i] < 0x20U || d[i] > 0x7EU) { return false; } } return true; }
bool cv_line(cv_clear_sign_summary_t *s, const char *label, const void *text, size_t n)
{
    if (s->extra_line_count >= CV_CLEAR_MAX_EXTRA_LINES || !cv_plain(text, n)) { return false; }
    int w = snprintf(s->extra_lines[s->extra_line_count++], CV_CLEAR_MAX_TEXT, "%s%.*s", label, (int)n, (const char *)text);
    return w > 0 && (size_t)w < CV_CLEAR_MAX_TEXT;
}

void cv_say_net(cv_clear_sign_summary_t *s, const char *name, const char *unit)
{ snprintf(s->network, sizeof(s->network), "%s", name); snprintf(s->token_symbol, sizeof(s->token_symbol), "%s", unit); }
bool cv_say_fee(cv_clear_sign_summary_t *s, uint64_t v, unsigned dec, const char *unit, uint64_t high)
{ if (v > high) { s->warning_flags |= CV_WARN_HIGH_FEE; } return cv_amount(v, dec, unit, s->fee, sizeof(s->fee)); }
bool cv_say_amount(cv_clear_sign_summary_t *s, uint64_t v, unsigned dec, const char *unit) { return v != 0U && cv_amount(v, dec, unit, s->amount, sizeof(s->amount)); }

/* -------------------------------------------------------------------- keys */
bool cv_secp_pub(const cv_hd_key_t *k, uint8_t out[33], uint8_t full[65])
{
    secp256k1_context *c = cv_secp256k1_context();
    secp256k1_pubkey p;
    size_t n = 33U, f = 65U;
    bool ok = c != NULL && secp256k1_ec_pubkey_create(c, &p, k->privkey) == 1 &&
              secp256k1_ec_pubkey_serialize(c, out, &n, &p, SECP256K1_EC_COMPRESSED) == 1 &&
              (full == NULL || secp256k1_ec_pubkey_serialize(c, full, &f, &p, SECP256K1_EC_UNCOMPRESSED) == 1);
    if (c != NULL) { secp256k1_context_destroy(c); }
    return ok;
}
bool cv_secp_expand(const uint8_t pub[33], uint8_t full[65])
{
    secp256k1_context *c = cv_secp256k1_context();
    secp256k1_pubkey p;
    size_t n = 65U;
    bool ok = c != NULL && secp256k1_ec_pubkey_parse(c, &p, pub, 33U) == 1 && secp256k1_ec_pubkey_serialize(c, full, &n, &p, SECP256K1_EC_UNCOMPRESSED) == 1;
    if (c != NULL) { secp256k1_context_destroy(c); }
    return ok;
}
bool cv_secp_sign(const cv_hd_key_t *k, const uint8_t hash[32], uint8_t sig[65])
{
    secp256k1_context *c = cv_secp256k1_context();
    secp256k1_ecdsa_recoverable_signature s;
    secp256k1_pubkey own, got;
    int id = 0;
    bool ok = c != NULL && secp256k1_ecdsa_sign_recoverable(c, &s, hash, k->privkey, NULL, NULL) == 1 &&
              secp256k1_ec_pubkey_create(c, &own, k->privkey) == 1 && secp256k1_ecdsa_recover(c, &got, &s, hash) == 1 &&
              secp256k1_ec_pubkey_cmp(c, &own, &got) == 0 &&
              secp256k1_ecdsa_recoverable_signature_serialize_compact(c, sig, &id, &s) == 1;
    sig[64] = (uint8_t)id;
    if (c != NULL) { secp256k1_context_destroy(c); }
    if (!ok) { cv_secure_zeroize(sig, 65U); }
    return ok;
}
bool cv_schnorr_sign(const cv_hd_key_t *k, const uint8_t hash[32], uint8_t sig[64])
{
    secp256k1_context *c = cv_secp256k1_context();
    secp256k1_keypair kp;
    secp256k1_xonly_pubkey x;
    uint8_t aux[32];
    bool ok = c != NULL && cv_platform_random(aux, sizeof(aux)) == 0 && secp256k1_keypair_create(c, &kp, k->privkey) == 1 &&
              secp256k1_keypair_xonly_pub(c, &x, NULL, &kp) == 1 && secp256k1_schnorrsig_sign32(c, sig, hash, &kp, aux) == 1 &&
              secp256k1_schnorrsig_verify(c, sig, hash, 32U, &x) == 1;
    cv_secure_zeroize(&kp, sizeof(kp));
    if (c != NULL) { secp256k1_context_destroy(c); }
    if (!ok) { cv_secure_zeroize(sig, 64U); }
    return ok;
}
bool cv_ed_pub(const cv_hd_key_t *k, uint8_t out[32])
{
    if (k->curve == CV_CURVE_CARDANO) { return crypto_scalarmult_ed25519_base_noclamp(out, k->privkey) == 0; }
    uint8_t sk[64];
    bool ok = crypto_sign_ed25519_seed_keypair(out, sk, k->privkey) == 0;
    cv_secure_zeroize(sk, sizeof(sk));
    return ok;
}
/* Ed25519 with an already expanded key: the scalar and the nonce half */
static bool cardano_sign(const cv_hd_key_t *k, const uint8_t *m, size_t n, uint8_t sig[64])
{
    uint8_t pk[32], h[64], r[32], a[32];
    static const uint8_t zero[32];
    crypto_hash_sha512_state c;
    bool ok = cv_ed_pub(k, pk);
    crypto_hash_sha512_init(&c); crypto_hash_sha512_update(&c, k->right, 32U); crypto_hash_sha512_update(&c, m, n); crypto_hash_sha512_final(&c, h);
    crypto_core_ed25519_scalar_reduce(r, h);
    ok = ok && crypto_scalarmult_ed25519_base_noclamp(sig, r) == 0;
    crypto_hash_sha512_init(&c); crypto_hash_sha512_update(&c, sig, 32U); crypto_hash_sha512_update(&c, pk, 32U); crypto_hash_sha512_update(&c, m, n); crypto_hash_sha512_final(&c, h);
    uint8_t e[32], wide[64];
    crypto_core_ed25519_scalar_reduce(e, h);
    memcpy(wide, k->privkey, 32U); memcpy(wide + 32, zero, 32U);
    crypto_core_ed25519_scalar_reduce(a, wide);
    crypto_core_ed25519_scalar_mul(a, a, e);
    crypto_core_ed25519_scalar_add(sig + 32, a, r);
    ok = ok && crypto_sign_ed25519_verify_detached(sig, m, n, pk) == 0;
    cv_secure_zeroize(r, sizeof(r)); cv_secure_zeroize(a, sizeof(a)); cv_secure_zeroize(wide, sizeof(wide)); cv_secure_zeroize(h, sizeof(h)); cv_secure_zeroize(&c, sizeof(c));
    return ok;
}
bool cv_ed_sign(const cv_hd_key_t *k, const uint8_t *m, size_t n, uint8_t sig[64])
{
    uint8_t pk[32], sk[64];
    bool ok = (k->curve == CV_CURVE_CARDANO) ? cardano_sign(k, m, n, sig) :
              (crypto_sign_ed25519_seed_keypair(pk, sk, k->privkey) == 0 &&
               crypto_sign_ed25519_detached(sig, NULL, m, n, sk) == 0 && crypto_sign_ed25519_verify_detached(sig, m, n, pk) == 0);
    cv_secure_zeroize(sk, sizeof(sk));
    if (!ok) { cv_secure_zeroize(sig, 64U); }
    return ok;
}
/* libsodium's own decompression, the same test Solana makes. Its point type fits in 160 bytes. */
extern int ge25519_frombytes(void *h, const unsigned char *s);
bool cv_ed_on_curve(const uint8_t p[32]) { uint64_t point[20]; return ge25519_frombytes(point, p) == 0; }

/* ------------------------------------------------------------ whole payments */
#define BUILT_MAX 1500U
static bool complete(const cv_clear_sign_summary_t *s)
{ return s->network[0] != '\0' && s->recipient[0] != '\0' && s->amount[0] != '\0' && s->fee[0] != '\0' && (s->warning_flags & CV_WARN_BLIND_SIGN_BLOCKED) == 0U; }
cv_coin_err_t cv_build_parse(cv_build_t f, const uint8_t *raw, size_t n, cv_clear_sign_summary_t *s)
{
    static const uint8_t nobody[33];
    static uint8_t buf[BUILT_MAX];
    cv_msg_t m;
    if (raw == NULL || s == NULL) { return CV_COIN_ERR_INVALID_ARG; }
    memset(s, 0, sizeof(*s));
    memset(&m, 0, sizeof(m));
    cv_rd_t r = { raw, n, false };
    cv_w_t w = { buf, 0U, sizeof(buf), false };
    bool ok = f(&r, nobody, &w, &m, s) && cv_rd_end(&r) && !w.bad && complete(s);
    if (!ok) { s->warning_flags |= CV_WARN_BLIND_SIGN_BLOCKED; }
    return ok ? CV_COIN_OK : CV_COIN_ERR_BLIND_SIGN_REFUSED;
}
cv_coin_err_t cv_build_sign(cv_build_t f, const cv_hd_key_t *k, const uint8_t *raw, size_t n, uint8_t *sig, size_t *len)
{
    cv_clear_sign_summary_t s;
    cv_msg_t m;
    if (k == NULL || raw == NULL || sig == NULL || len == NULL) { return CV_COIN_ERR_INVALID_ARG; }
    bool ed = k->curve != CV_CURVE_SECP256K1;
    size_t head = ed ? 96U : 98U;
    if (*len < head) { return CV_COIN_ERR_INVALID_ARG; }
    memset(&s, 0, sizeof(s));
    memset(&m, 0, sizeof(m));
    cv_rd_t r = { raw, n, false };
    if (!ed) { sig[97] = 0U; }
    size_t room = *len - head;
    cv_w_t w = { sig + head, 0U, (room < BUILT_MAX) ? room : BUILT_MAX, false };
    bool ok = (ed ? cv_ed_pub(k, sig) : cv_secp_pub(k, sig, NULL)) &&
              f(&r, sig, &w, &m, &s) && cv_rd_end(&r) && !w.bad && complete(&s) &&
              (ed ? cv_ed_sign(k, m.d, m.n, sig + 32) : (m.n == 32U && (m.schnorr ? cv_schnorr_sign(k, m.d, sig + 33) : cv_secp_sign(k, m.d, sig + 33))));
    if (!ok) { cv_secure_zeroize(sig, *len); return CV_COIN_ERR_SIGN_FAIL; }
    *len = head + w.n;
    return CV_COIN_OK;
}
