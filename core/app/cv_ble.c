#include "cv_ble.h"
#include <stdio.h>
#include <string.h>
#include <sodium/crypto_scalarmult_curve25519.h>
#include "cv_entropy_bip39.h"
#include "mbedtls/gcm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"

typedef enum { IDLE, COMMITTED, ASKING, OPEN } stage_t;
static struct {
    const cv_ble_io_t *io;
    cv_ble_store_t st;
    cv_wire_reasm_t rx;
    stage_t stage;
    bool pairing;
    uint8_t commit[32], eph[32], peer[32], in[32], out[32], proof[32];
    uint64_t rx_n, tx_n;
} B;
static uint8_t g_plain[CV_WIRE_MAX_PAYLOAD_LEN];
static uint8_t g_cipher[CV_WIRE_MAX_PAYLOAD_LEN];
static uint8_t g_pk[40U * CV_WIRE_PKT_SIZE];

static void raw(uint16_t cmd, const uint8_t *d, size_t n)
{
    size_t c = 0U;
    if (n > CV_WIRE_MAX_PAYLOAD_LEN || cv_wire_encode_packets(cmd, 0U, d, (uint16_t)n, g_pk, 40U, &c) != CV_WIRE_OK) { return; }
    for (size_t i = 0U; i < c; i++) { B.io->send(g_pk + (i * CV_WIRE_PKT_SIZE)); }
}
void cv_ble_reset(void)
{
    cv_secure_zeroize(B.eph, sizeof(B.eph)); cv_secure_zeroize(B.in, sizeof(B.in)); cv_secure_zeroize(B.out, sizeof(B.out));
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
/* Three exchanges: both ephemeral keys give secrecy, each static key proves its owner. */
static bool agree(const uint8_t as[32], const uint8_t ae[32], const uint8_t ds[32], const uint8_t de[32], const uint8_t t[32])
{
    static const uint8_t info[] = "ColdVault radio v1";
    uint8_t ikm[96], okm[96];
    bool ok = crypto_scalarmult_curve25519(ikm, B.eph, ae) == 0 && crypto_scalarmult_curve25519(ikm + 32, B.eph, as) == 0 &&
              crypto_scalarmult_curve25519(ikm + 64, B.st.key, ae) == 0 &&     /* refuses points of low order */
              mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), t, 32U, ikm, sizeof(ikm), info, sizeof(info) - 1U, okm, sizeof(okm)) == 0;
    (void)ds; (void)de;                                /* bound through t */
    memcpy(B.in, okm, 32U); memcpy(B.out, okm + 32, 32U); memcpy(B.proof, okm + 64, 32U);
    B.rx_n = B.tx_n = 0U;
    cv_secure_zeroize(ikm, sizeof(ikm)); cv_secure_zeroize(okm, sizeof(okm)); cv_secure_zeroize(B.eph, sizeof(B.eph));
    return ok;
}
static bool new_eph(uint8_t pub[32]) { return cv_platform_random(B.eph, 32U) == 0 && crypto_scalarmult_curve25519_base(pub, B.eph) == 0; }

static uint8_t g_de[32];                               /* our public ephemeral of this pairing */
static void pair1(const uint8_t *d, size_t n)
{
    uint8_t r[64];
    if (!B.pairing || n != 33U || d[0] != 1U || B.stage != IDLE || crypto_scalarmult_curve25519_base(r, B.st.key) != 0 || !new_eph(g_de)) { hang_up(); return; }
    memcpy(B.commit, d + 1, 32U);
    memcpy(r + 32, g_de, 32U);
    B.stage = COMMITTED;
    raw(CV_BLE_PAIR1 | 0x8000U, r, 64U);
}
static void pair2(const uint8_t *d, size_t n)
{
    uint8_t c[32], ds[32], t[32], s[32];
    char six[8];
    const uint8_t *const a[3] = { d, d + 32, d + 64 };
    if (!B.pairing || B.stage != COMMITTED || n != 96U || !sha(c, "ColdVault pair commit", a, 3U) || cv_ct_memcmp(c, B.commit, 32U) != 0 ||
        crypto_scalarmult_curve25519_base(ds, B.st.key) != 0) { hang_up(); return; }
    const uint8_t *const all[5] = { d, d + 32, d + 64, ds, g_de };
    if (!sha(t, "ColdVault pair keys", all, 5U) || !agree(d, d + 32, ds, g_de, t) || !sha(s, "ColdVault pair code", all, 5U)) { hang_up(); return; }
    memcpy(B.peer, d, 32U);
    B.pairing = false;                                 /* one attempt per press of the button */
    B.stage = ASKING;
    uint32_t v = ((uint32_t)s[0] << 24) | ((uint32_t)s[1] << 16) | ((uint32_t)s[2] << 8) | s[3];   /* bias under 1 in 4000 */
    snprintf(six, sizeof(six), "%06lu", (unsigned long)(v % 1000000U));
    B.io->code(six);
}
static void resume(const uint8_t *d, size_t n)
{
    uint8_t r[64], ds[32], t[32];
    bool known = false;
    for (uint32_t i = 0U; n == 65U && i < B.st.count; i++) { if (memcmp(B.st.peer[i], d + 1, 32U) == 0) { known = true; } }
    if (!known || d[0] != 1U || B.stage != IDLE || crypto_scalarmult_curve25519_base(ds, B.st.key) != 0 || !new_eph(r)) { hang_up(); return; }
    const uint8_t *const all[4] = { d + 1, d + 33, ds, r };
    if (!sha(t, "ColdVault resume keys", all, 4U) || !agree(d + 1, d + 33, ds, r, t)) { hang_up(); return; }
    memcpy(r + 32, B.proof, 32U);
    B.stage = OPEN;                                    /* an impostor learns nothing: its first message will not decrypt */
    raw(CV_BLE_RESUME | 0x8000U, r, 64U);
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
    if (ok) { B.st = s; B.stage = OPEN; raw(CV_BLE_PAIR2 | 0x8000U, B.proof, 32U); }
    cv_secure_zeroize(&s, sizeof(s));
    if (!ok) { hang_up(); }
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
    memcpy(m.payload, g_plain + 2, len - 2U);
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
    B.st.version = 1U;
    return (cv_platform_random(B.st.key, 32U) == 0 && B.io->save(&B.st, sizeof(B.st)) == 0) ? 0 : -1;
}
int cv_ble_init(const cv_ble_io_t *io)
{
    memset(&B, 0, sizeof(B));
    B.io = io;
    int rc = io->load(&B.st, sizeof(B.st));
    if (rc == 0 && B.st.version == 1U && B.st.count <= CV_BLE_MAX_PEERS) { return 0; }
    return fresh();                                    /* none yet or damaged: pair again */
}
int cv_ble_forget(void) { if (B.io == NULL) { return 0; } hang_up(); return fresh(); }
