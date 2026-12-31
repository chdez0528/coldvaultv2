/* What the smaller coins share: a request reader, a writer that cannot overrun,
 * hashes, address encodings, and signing that is checked before it leaves. */
#ifndef CV_COIN_UTIL_H
#define CV_COIN_UTIL_H
#include "cv_coin_registry.h"

/* Reader. A short or overlong request turns `bad` on; callers check cv_rd_end(). */
typedef struct { const uint8_t *p; size_t n; bool bad; } cv_rd_t;
const uint8_t *cv_rd(cv_rd_t *r, size_t n);            /* never NULL: points at zeros once bad */
uint64_t cv_rd_le(cv_rd_t *r, unsigned bytes);
bool cv_rd_end(const cv_rd_t *r);

/* Writer into a caller's buffer. */
typedef struct { uint8_t *p; size_t n, max; bool bad; } cv_w_t;
void cv_w(cv_w_t *w, const void *d, size_t n);
void cv_w8(cv_w_t *w, uint8_t v);
void cv_w_be(cv_w_t *w, uint64_t v, unsigned bytes);
void cv_w_le(cv_w_t *w, uint64_t v, unsigned bytes);
void cv_w_varint(cv_w_t *w, uint64_t v);               /* LEB128: protobuf, BCS, Tezos numbers */
void cv_w_pb(cv_w_t *w, unsigned field, const void *d, size_t n);    /* protobuf bytes field */
void cv_w_pbv(cv_w_t *w, unsigned field, uint64_t v);                /* protobuf number field, 0 is left out */

/* Hashes */
typedef struct { uint64_t h[8], t; uint8_t b[128]; size_t n, out; } cv_blake2b_t;
void cv_blake2b_init(cv_blake2b_t *c, size_t out, const void *key, size_t keylen, const char *personal16);
void cv_blake2b_update(cv_blake2b_t *c, const void *d, size_t n);
void cv_blake2b_final(cv_blake2b_t *c, uint8_t *out);
void cv_blake2b(const void *d, size_t n, uint8_t *out, size_t outlen);
bool cv_sha256(const void *d, size_t n, uint8_t out[32]);
bool cv_sha256d(const void *d, size_t n, uint8_t out[32]);
bool cv_sha512_256(const uint8_t *d, size_t n, uint8_t out[32]);    /* at most 111 bytes */
bool cv_hash160(const void *d, size_t n, uint8_t out[20]);
uint16_t cv_crc16(const uint8_t *d, size_t n);         /* XMODEM: Stellar, TON */

/* Text */
bool cv_base58_with(const char *alphabet, const uint8_t *in, size_t n, char *out, size_t max);
bool cv_base58check(const char *alphabet, const uint8_t *prefix, size_t pn, const uint8_t *body, size_t n, char *out, size_t max);
bool cv_base32(const char *alphabet, const uint8_t *in, size_t n, char *out, size_t max);
bool cv_bech32(const char *hrp, const uint8_t *in, size_t n, char *out, size_t max);
bool cv_cashaddr(const char *hrp, uint8_t version, const uint8_t *in, size_t n, char *out, size_t max);
void cv_hex(const uint8_t *in, size_t n, char *out, size_t max);
bool cv_amount(uint64_t v, unsigned decimals, const char *unit, char *out, size_t max);
bool cv_amount_be(const uint8_t *be, size_t n, unsigned decimals, const char *unit, char *out, size_t max);
/* Text that came from the computer: printable ASCII only, so it cannot pretend to be something else. */
bool cv_plain(const uint8_t *d, size_t n);
bool cv_line(cv_clear_sign_summary_t *s, const char *label, const void *text, size_t n);
extern const char cv_b58_btc[];

/* Keys and signatures. Every signature is verified before it is returned. */
bool cv_secp_pub(const cv_hd_key_t *k, uint8_t out[33], uint8_t full[65]);     /* full may be NULL */
bool cv_eth_text(const cv_hd_key_t *k, char *out, size_t max);
bool cv_secp_expand(const uint8_t pub[33], uint8_t full[65]);
bool cv_secp_sign(const cv_hd_key_t *k, const uint8_t hash[32], uint8_t sig[65]);
bool cv_schnorr_sign(const cv_hd_key_t *k, const uint8_t hash[32], uint8_t sig[64]);
bool cv_ed_pub(const cv_hd_key_t *k, uint8_t out[32]);
bool cv_ed_sign(const cv_hd_key_t *k, const uint8_t *m, size_t n, uint8_t sig[64]);
bool cv_ed_on_curve(const uint8_t p[32]);

/* What every payment screen needs */
void cv_say_net(cv_clear_sign_summary_t *s, const char *name, const char *unit);
bool cv_say_fee(cv_clear_sign_summary_t *s, uint64_t v, unsigned dec, const char *unit, uint64_t high);
bool cv_say_amount(cv_clear_sign_summary_t *s, uint64_t v, unsigned dec, const char *unit);

/*
 * A coin whose payment the device writes itself. build() reads the request,
 * fills in what the person sees, and writes the payment as the network wants it
 * into w, with the bytes to sign (at most 64, or the payment itself) in *m.
 * pub is our own public key. While only showing, pub is zeros.
 * The answer to the computer is: public key, signature, payment.
 */
typedef struct { uint8_t hash[64]; const uint8_t *d; size_t n; bool schnorr; } cv_msg_t;
typedef bool (*cv_build_t)(cv_rd_t *r, const uint8_t *pub, cv_w_t *w, cv_msg_t *m, cv_clear_sign_summary_t *s);
cv_coin_err_t cv_build_parse(cv_build_t f, const uint8_t *raw, size_t n, cv_clear_sign_summary_t *s);
cv_coin_err_t cv_build_sign(cv_build_t f, const cv_hd_key_t *k, const uint8_t *raw, size_t n, uint8_t *sig, size_t *len);
#define CV_BUILT_COIN(var, id, slip, curve_, sym, nm, build, addr) \
    static cv_coin_err_t var##_p(const uint8_t *r, size_t n, cv_clear_sign_summary_t *s) { return cv_build_parse(build, r, n, s); } \
    static cv_coin_err_t var##_s(const cv_hd_key_t *k, const uint8_t *r, size_t n, uint8_t *o, size_t *l) { return cv_build_sign(build, k, r, n, o, l); } \
    static cv_coin_err_t var##_a(const cv_hd_key_t *k, uint32_t t, char *o, size_t n) { (void)t; return (k != NULL && o != NULL && addr(k, o, n)) ? CV_COIN_OK : CV_COIN_ERR_SIGN_FAIL; } \
    const cv_coin_adapter_t var = { .coin_id = id, .slip44_coin_type = slip, .curve = curve_, .symbol = sym, .name = nm, .parse_tx = var##_p, .derive_address = var##_a, .sign_tx = var##_s }
#endif
