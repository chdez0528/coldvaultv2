#include "cv_ble.h"
#include <stdio.h>
#include <string.h>
#include <sodium/crypto_scalarmult_curve25519.h>
#include "cv_entropy_bip39.h"
#include "mbedtls/gcm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"
#define MLK_CONFIG_FILE "cv_mlkem.h"
#include "mlkem_native.h"

#define VERSION 2U
#define EK 1184U                                       /* the app's ML-KEM key */
#define CT 1088U                                       /* our answer to it */
#define PSK 32U
_Static_assert(EK == MLKEM768_PUBLICKEYBYTES && CT == MLKEM768_CIPHERTEXTBYTES, "ML-KEM-768");

typedef enum { IDLE, COMMITTED, ASKING, OPEN } stage_t;
static struct {
    const cv_ble_io_t *io;
    cv_ble_store_t st;
    cv_wire_reasm_t rx;
    stage_t stage;
    bool pairing;
    uint8_t commit[32], eph[32], peer[32], in[32], out[32], proof[32], kem[32];
    uint64_t rx_n, tx_n;
} B;
static uint8_t g_plain[CV_WIRE_MAX_PAYLOAD_LEN];
static uint8_t g_cipher[CV_WIRE_MAX_PAYLOAD_LEN];      /* until a channel is open: the answer that opens it */

static void raw(uint16_t cmd, const uint8_t *d, size_t n)
{
    size_t c = 0U;
    if (n > CV_WIRE_MAX_PAYLOAD_LEN || cv_wire_encode_packets(cmd, 0U, d, (uint16_t)n, B.io->packets, 40U, &c) != CV_WIRE_OK) { return; }
    for (size_t i = 0U; i < c; i++) { B.io->send(B.io->packets + (i * CV_WIRE_PKT_SIZE)); }
}
void cv_ble_reset(void)
{
    cv_secure_zeroize(B.eph, sizeof(B.eph)); cv_secure_zeroize(B.kem, sizeof(B.kem)); cv_secure_zeroize(B.in, sizeof(B.in)); cv_secure_zeroize(B.out, sizeof(B.out));
    cv_secure_zeroize(g_plain, sizeof(g_plain));
    memset(&B.rx, 0, sizeof(B.rx));
    B.stage = IDLE;
    B.rx_n = B.tx_n = 0U;
}
static void hang_up(void) { cv_ble_reset(); B.io->drop(); }
static bool sha(uint8_t out[32], const char *tag, const uint8_t *const *p, unsigned n)
{
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    int rc = mbedtls_sha256_starts(&c, 0) | mbedtls_sha256_update(&c, (const uint8_t *)tag, strlen(tag));
    for (unsigned i = 0U; i < n; i++) { rc |= mbedtls_sha256_update(&c, p[i], 32U); }
    rc |= mbedtls_sha256_finish(&c, out);
    mbedtls_sha256_free(&c);
    return rc == 0;
}
/* Locks a new secret to the app's ML-KEM key. Refuses a malformed key. */
static bool lock(const uint8_t ek[EK], uint8_t ct[CT])
{
    uint8_t m[32];
    bool ok = cv_platform_random(m, sizeof(m)) == 0 && cv_mlkem_enc_derand(ct, B.kem, ek, m) == 0;
    cv_secure_zeroize(m, sizeof(m));
    return ok;
}
/* What an app needs besides its key to come back. Made again whenever asked for. */
static bool resume_secret(const uint8_t peer[32], uint8_t out[PSK])
{
    static const uint8_t info[] = "ColdVault radio resume";
    return mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), peer, 32U, B.st.secret, 32U, info, sizeof(info) - 1U, out, PSK) == 0;
}
/* The ML-KEM secret and three X25519 exchanges: both ephemeral keys give secrecy, each
 * static key proves its owner. psk is the resume secret, zero while pairing. */
static bool agree(const uint8_t as[32], const uint8_t ae[32], const uint8_t psk[PSK], const uint8_t t[32])
{
    static const uint8_t info[] = "ColdVault radio v2";
    uint8_t ikm[160], okm[96];
    memcpy(ikm + 96, B.kem, 32U); memcpy(ikm + 128, psk, PSK);
    bool ok = crypto_scalarmult_curve25519(ikm, B.eph, ae) == 0 && crypto_scalarmult_curve25519(ikm + 32, B.eph, as) == 0 &&
              crypto_scalarmult_curve25519(ikm + 64, B.st.key, ae) == 0 &&     /* refuses points of low order */
              mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), t, 32U, ikm, sizeof(ikm), info, sizeof(info) - 1U, okm, sizeof(okm)) == 0;
    memcpy(B.in, okm, 32U); memcpy(B.out, okm + 32, 32U); memcpy(B.proof, okm + 64, 32U);
    B.rx_n = B.tx_n = 0U;
    cv_secure_zeroize(ikm, sizeof(ikm)); cv_secure_zeroize(okm, sizeof(okm)); cv_secure_zeroize(B.kem, sizeof(B.kem)); cv_secure_zeroize(B.eph, sizeof(B.eph));
    return ok;
}
static bool new_eph(uint8_t pub[32]) { return cv_platform_random(B.eph, 32U) == 0 && crypto_scalarmult_curve25519_base(pub, B.eph) == 0; }

static uint8_t g_de[32];                               /* our public ephemeral of this pairing */
static void pair1(const uint8_t *d, size_t n)
{
    uint8_t r[64];
    if (!B.pairing || n != 33U || d[0] != VERSION || B.stage != IDLE || crypto_scalarmult_curve25519_base(r, B.st.key) != 0 || !new_eph(g_de)) { hang_up(); return; }
    memcpy(B.commit, d + 1, 32U);
    memcpy(r + 32, g_de, 32U);
    B.stage = COMMITTED;
    raw(CV_BLE_PAIR1 | 0x8000U, r, 64U);
}
static void pair2(const uint8_t *d, size_t n)
{
    static const uint8_t none[PSK];
    uint8_t c[32], ds[32], t[32], s[32], hk[32], hc[32];
    char six[8];
    const uint8_t *const a[4] = { d, d + 32, d + 64, hk };
    if (!B.pairing || B.stage != COMMITTED || n != 96U + EK || mbedtls_sha256(d + 96, EK, hk, 0) != 0 || !sha(c, "ColdVault pair commit", a, 4U) || cv_ct_memcmp(c, B.commit, 32U) != 0 ||
        crypto_scalarmult_curve25519_base(ds, B.st.key) != 0) { hang_up(); return; }
    if (!lock(d + 96, g_cipher) || mbedtls_sha256(g_cipher, CT, hc, 0) != 0) { hang_up(); return; }
    /* The code leaves out the ciphertext: nobody has committed to that one, so he who
     * made it could try many until the code fits. The proof covers it instead. */
    const uint8_t *const all[7] = { d, d + 32, d + 64, hk, ds, g_de, hc };
    if (!sha(t, "ColdVault pair keys", all, 7U) || !agree(d, d + 32, none, t) || !sha(s, "ColdVault pair code", all, 6U)) { hang_up(); return; }
    memcpy(B.peer, d, 32U);
    B.pairing = false;                                 /* one attempt per press of the button */
    B.stage = ASKING;
    uint32_t v = ((uint32_t)s[0] << 24) | ((uint32_t)s[1] << 16) | ((uint32_t)s[2] << 8) | s[3];   /* bias under 1 in 4000 */
    snprintf(six, sizeof(six), "%06lu", (unsigned long)(v % 1000000U));
    B.io->code(six);
}
static void resume(const uint8_t *d, size_t n)
{
    uint8_t ds[32], de[32], t[32], hk[32], hc[32], psk[PSK];
    bool known = false;
    for (uint32_t i = 0U; n == 65U + EK && i < B.st.count; i++) { if (memcmp(B.st.peer[i], d + 1, 32U) == 0) { known = true; } }
    if (!known || d[0] != VERSION || B.stage != IDLE || crypto_scalarmult_curve25519_base(ds, B.st.key) != 0 || !new_eph(de) ||
        mbedtls_sha256(d + 65, EK, hk, 0) != 0 || !lock(d + 65, g_cipher + 32) || mbedtls_sha256(g_cipher + 32, CT, hc, 0) != 0) { hang_up(); return; }
    const uint8_t *const all[6] = { d + 1, d + 33, hk, ds, de, hc };
    bool ok = sha(t, "ColdVault resume keys", all, 6U) && resume_secret(d + 1, psk) && agree(d + 1, d + 33, psk, t);
    cv_secure_zeroize(psk, sizeof(psk));
    if (!ok) { hang_up(); return; }
    memcpy(g_cipher, de, 32U); memcpy(g_cipher + 32 + CT, B.proof, 32U);
    B.stage = OPEN;                                    /* an impostor learns nothing: its first message will not decrypt */
    raw(CV_BLE_RESUME | 0x8000U, g_cipher, 32U + CT + 32U);
}
static int crypt(bool seal, const uint8_t key[32], uint64_t n, const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16])
{
    uint8_t iv[12] = { 0 };
    mbedtls_gcm_context g;
    for (unsigned i = 0U; i < 8U; i++) { iv[11U - i] = (uint8_t)(n >> (8U * i)); }
    mbedtls_gcm_init(&g);
    int rc = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256U);
    if (rc == 0) {
        rc = seal ? mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, len, iv, 12U, NULL, 0U, in, out, 16U, tag)
                  : mbedtls_gcm_auth_decrypt(&g, len, iv, 12U, NULL, 0U, tag, 16U, in, out);
    }
    mbedtls_gcm_free(&g);
    return rc;
}
void cv_ble_confirm(bool same)
{
    if (B.stage != ASKING) { return; }
    if (!same) { hang_up(); return; }
    cv_ble_store_t s = B.st;
    unsigned keep = 0U;
    memset(s.peer, 0, sizeof(s.peer));
    memcpy(s.peer[keep++], B.peer, 32U);
    for (uint32_t i = 0U; i < B.st.count && keep < CV_BLE_MAX_PEERS; i++) { if (memcmp(B.st.peer[i], B.peer, 32U) != 0) { memcpy(s.peer[keep++], B.st.peer[i], 32U); } }
    s.count = keep;
    bool ok = B.io->save(&s, sizeof(s)) == 0;
    if (ok) {
        uint8_t psk[PSK], *o = g_cipher + CT + 32U;
        B.st = s;
        memcpy(g_cipher + CT, B.proof, 32U);
        ok = resume_secret(B.peer, psk) && crypt(true, B.out, B.tx_n++, psk, PSK, o, o + PSK) == 0;
        cv_secure_zeroize(psk, sizeof(psk));
        if (ok) { B.stage = OPEN; raw(CV_BLE_PAIR2 | 0x8000U, g_cipher, CT + 32U + PSK + 16U); }
    }
    cv_secure_zeroize(&s, sizeof(s));
    if (!ok) { hang_up(); }
}

static void data(const uint8_t *d, size_t n)
{
    static cv_wire_msg_t m;
    uint64_t c = 0U;
    if (B.stage != OPEN || n < 8U + 2U + 16U) { hang_up(); return; }
    for (unsigned i = 0U; i < 8U; i++) { c = (c << 8) | d[i]; }
    size_t len = n - 24U;
    uint8_t tag[16];
    memcpy(tag, d + n - 16U, 16U);
    /* Exactly the next number: nothing repeated, reordered or left out goes unnoticed. */
    if (c != B.rx_n || crypt(false, B.in, c, d + 8, len, g_plain, tag) != 0) { hang_up(); return; }
    B.rx_n++;
    memset(&m, 0, sizeof(m));
    m.cmd_id = (uint16_t)(((uint16_t)g_plain[0] << 8) | g_plain[1]);
    m.payload_len = (uint16_t)(len - 2U);
    m.payload = g_plain + 2;
    B.io->message(&m);
}
void cv_ble_reply(uint16_t cmd, const uint8_t *d, size_t n)
{
    if (B.stage != OPEN || n + 26U > CV_WIRE_MAX_PAYLOAD_LEN) { return; }
    uint8_t *p = g_plain;
    p[0] = (uint8_t)(cmd >> 8); p[1] = (uint8_t)cmd;
    if (n > 0U) { memmove(p + 2, d, n); }
    for (unsigned i = 0U; i < 8U; i++) { g_cipher[7U - i] = (uint8_t)(B.tx_n >> (8U * i)); }
    if (crypt(true, B.out, B.tx_n, p, n + 2U, g_cipher + 8, g_cipher + 8 + n + 2U) != 0) { hang_up(); return; }
    B.tx_n++;
    raw(CV_BLE_DATA | 0x8000U, g_cipher, n + 26U);
}
void cv_ble_rx(const uint8_t pkt[64], uint64_t now)
{
    static cv_wire_msg_t m;
    if (B.io == NULL) { return; }
    cv_wire_err_t rc = cv_wire_reasm_feed(&B.rx, pkt, CV_WIRE_PKT_SIZE, now, &m);
    if (rc == CV_WIRE_MORE) { return; }
    if (rc != CV_WIRE_OK) { hang_up(); return; }
    switch (m.cmd_id) {
        case CV_BLE_PAIR1:  pair1(m.payload, m.payload_len); break;
        case CV_BLE_PAIR2:  pair2(m.payload, m.payload_len); break;
        case CV_BLE_RESUME: resume(m.payload, m.payload_len); break;
        case CV_BLE_DATA:   data(m.payload, m.payload_len); break;
        default:            hang_up(); break;          /* nothing is ever accepted in the clear */
    }
}
void cv_ble_allow_pairing(bool on) { B.pairing = on; if (!on && (B.stage == COMMITTED || B.stage == ASKING)) { hang_up(); } }
bool cv_ble_ready(void) { return B.stage == OPEN; }
unsigned cv_ble_peers(void) { return B.st.count; }
static int fresh(void)
{
    memset(&B.st, 0, sizeof(B.st));
    B.st.version = VERSION;
    return (cv_platform_random(B.st.key, 32U) == 0 && cv_platform_random(B.st.secret, 32U) == 0 && B.io->save(&B.st, sizeof(B.st)) == 0) ? 0 : -1;
}
int cv_ble_init(const cv_ble_io_t *io)
{
    memset(&B, 0, sizeof(B));
    B.io = io;
    int rc = io->load(&B.st, sizeof(B.st));
    if (rc == 0 && B.st.version == VERSION && B.st.count <= CV_BLE_MAX_PEERS) { return 0; }
    return fresh();                                    /* none yet or damaged: pair again */
}
int cv_ble_forget(void) { if (B.io == NULL) { return 0; } hang_up(); return fresh(); }
