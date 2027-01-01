/*
 * SE050C1 over NXP's nano package, always inside an SCP03 channel.
 *
 * Each wallet gets its own pair of objects, never reused:
 *   U  a PIN object. The chip compares it, counts wrong tries and dies after 8.
 *      Without the PIN nobody may delete or overwrite it, so tries cannot be bought back
 *      by replacing it, not even with full control of the MCU.
 *   S  32 random bytes. Readable only in a session opened with U. Deleting S
 *      is how a wallet is erased.
 *   BOX the encrypted seed. Same rules as S, so the main chip's flash holds no
 *      copy of it, and this chip alone cannot decrypt it.
 */
#include "cv_chips.h"
#include "cv_entropy_bip39.h"
#include "cv_hal.h"
#include "cv_pin_vault.h"
#include "mbedtls/aes.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"
#include "se05x_APDU_apis.h"
#include "smCom.h"
#include "phNxpEse_Api.h"

/* Published by NXP for every SE050C1 (AN12436). Replaced during factory setup. */
const uint8_t se050_factory_keys[3][16] = {
    { 0x85, 0x2B, 0x59, 0x62, 0xE9, 0xCC, 0xE5, 0xD0, 0xBE, 0x74, 0x6B, 0x83, 0x3B, 0xCC, 0x62, 0x87 },
    { 0xDB, 0x0A, 0xA3, 0x19, 0xA4, 0x08, 0x69, 0x6C, 0x8E, 0x10, 0x7A, 0xB4, 0xE3, 0xC2, 0x6B, 0x47 },
    { 0x4C, 0x2F, 0x75, 0xC6, 0xA2, 0x78, 0xA4, 0xAE, 0xE5, 0xC9, 0xAF, 0x7C, 0x50, 0xEE, 0xA8, 0x0C } };

#define ID_U(n) (0x43000000U | (((n) & 0x7FFFFFU) << 1))
#define ID_S(n) (ID_U(n) | 1U)
#define ID_BOX(n) (0x45000000U | ((n) & 0xFFFFFFU))
#define BOX_MAX 128U
#define KEY_VERSION 0x0BU

static Se05xSession_t g_s;
static uint8_t g_keys[3][16];
static bool g_have_keys, g_open;

static void set_keys(const uint8_t k[3][16])
{
    memcpy(g_keys, k, sizeof(g_keys));
    g_s.pScp03_enc_key = g_keys[0]; g_s.pScp03_mac_key = g_keys[1]; g_s.pScp03_dek_key = g_keys[2];
    g_s.scp03_enc_key_len = g_s.scp03_mac_key_len = g_s.scp03_dek_key_len = 16U;
}
static int open_session(bool security_domain)
{
    pin_write(GPIOB, 15U, false); sys_delay_ms(3U);    /* ENA low resets the chip */
    pin_write(GPIOB, 15U, true);  sys_delay_ms(10U);
    uint8_t k[3][16];
    memcpy(k, g_keys, sizeof(k));
    memset(&g_s, 0, sizeof(g_s));
    set_keys(k);
    cv_secure_zeroize(k, sizeof(k));
    g_s.skip_applet_select = security_domain ? 1U : 0U;
    g_open = Se05x_API_SessionOpen(&g_s) == SM_OK && g_s.scp03_session == 1U;
    return g_open ? 0 : -1;
}
void se050_sleep(void)
{
    g_open = false;                                    /* the next command opens a new channel */
    cv_secure_zeroize(&g_s, sizeof(g_s));
    pin_write(GPIOB, 15U, false);
}
int se050_open(const uint8_t keys[3][16])
{
    set_keys(keys);
    g_have_keys = true;
    return open_session(false);
}
static bool ready(void) { return g_have_keys && (g_open || open_session(false) == 0); }

static smStatus_t send(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *d, size_t n, uint8_t *r, size_t *rn)
{
    const tlvHeader_t h = { { cla, ins, p1, p2 } };
    if (n > MAX_APDU_BUFFER - 64U) { return SM_NOT_OK; }
    if (n > 0U) { memcpy(g_s.apdu_buffer, d, n); }
    size_t got = sizeof(g_s.apdu_buffer);
    smStatus_t rc = DoAPDUTxRx(&g_s, &h, g_s.apdu_buffer, n, g_s.apdu_buffer, &got, 0U);
    if (rc == SM_NOT_OK) { g_open = false; }           /* channel lost: open a new one next time */
    if (rc == SM_OK) {
        if (got < 2U) { return SM_NOT_OK; }
        rc = (smStatus_t)(((unsigned)g_s.apdu_buffer[got - 2U] << 8) | g_s.apdu_buffer[got - 1U]);
        got -= 2U;
        if (r != NULL) { if (got > *rn) { return SM_NOT_OK; } memcpy(r, g_s.apdu_buffer, got); *rn = got; }
    }
    cv_secure_zeroize(g_s.apdu_buffer, sizeof(g_s.apdu_buffer));
    return rc;
}

static int ecb(const uint8_t k[16], const uint8_t in[16], uint8_t out[16])
{
    mbedtls_aes_context a;
    mbedtls_aes_init(&a);
    int rc = mbedtls_aes_setkey_enc(&a, k, 128U);
    if (rc == 0) { rc = mbedtls_aes_crypt_ecb(&a, MBEDTLS_AES_ENCRYPT, in, out); }
    mbedtls_aes_free(&a);
    return rc;
}
/* GlobalPlatform PUT KEY, as in NXP's ex_se05x_rotate_scp03_keys.c. */
int se050_replace_keys(const uint8_t old[3][16], const uint8_t new_[3][16])
{
    uint8_t c[1U + (3U * 23U)], want[10], r[32], one[16], kcv[16];
    size_t rn = sizeof(r), p = 0U;
    set_keys(old);
    if (open_session(true) != 0) { return -1; }
    memset(one, 1, sizeof(one));
    c[p++] = KEY_VERSION; want[0] = KEY_VERSION;
    int rc = 0;
    for (unsigned i = 0U; i < 3U && rc == 0; i++) {
        c[p] = 0x88U; c[p + 1U] = 17U; c[p + 2U] = 16U;
        rc = ecb(old[2], new_[i], c + p + 3U);
        if (rc == 0) { rc = ecb(new_[i], one, kcv); }
        c[p + 19U] = 3U;
        memcpy(c + p + 20U, kcv, 3U);
        memcpy(want + 1U + (3U * i), kcv, 3U);
        p += 23U;
    }
    if (rc == 0) { rc = (send(0x80U, 0xD8U, KEY_VERSION, 0x81U, c, p, r, &rn) == SM_OK && rn >= 10U && memcmp(r, want, 10U) == 0) ? 0 : -1; }
    cv_secure_zeroize(c, sizeof(c));
    g_open = false;
    return rc;
}

int se050_random(uint8_t *out, size_t len)
{
    for (unsigned t = 0U; t < 2U; t++) {
        const uint8_t q[4] = { 0x41U, 2U, 0U, (uint8_t)len };
        uint8_t r[80];
        size_t rn = sizeof(r);
        if (len == 0U || len > 64U || !ready()) { continue; }
        smStatus_t s = send(0x80U, 0x04U, 0x00U, 0x49U, q, 4U, r, &rn);
        bool ok = s == SM_OK && rn >= 2U && r[0] == 0x41U;
        size_t h = (ok && r[1] == 0x82U) ? 4U : 2U, n = ok ? ((h == 4U) ? ((size_t)r[2] << 8 | r[3]) : r[1]) : 0U;
        if (ok && n == len && rn == h + len) { memcpy(out, r + h, len); cv_secure_zeroize(r, sizeof(r)); return 0; }
    }
    return -1;
}

static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static void user_id(const uint8_t *pin_key, size_t n, uint8_t out[16])
{
    static const uint8_t tag[] = "ColdVault-SE050-PIN-v1";
    uint8_t d[32];
    (void)mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), pin_key, n, tag, sizeof(tag) - 1U, d);
    memcpy(out, d, 16U);
    cv_secure_zeroize(d, sizeof(d));
}
static size_t policy(uint8_t *p, uint32_t who, uint32_t rights)
{ p[0] = 8U; put32(p + 1, who); put32(p + 5, rights); return 9U; }

/* Runs one command inside applet session sid (UM11225/AN12413 ProcessSessionCmd). */
static smStatus_t in_session(const uint8_t sid[8], const uint8_t *apdu, size_t n, uint8_t *r, size_t *rn)
{
    uint8_t c[80];
    if (n > sizeof(c) - 12U) { return SM_NOT_OK; }
    c[0] = 0x10U; c[1] = 8U; memcpy(c + 2, sid, 8U);
    c[10] = 0x41U; c[11] = (uint8_t)n; memcpy(c + 12, apdu, n);
    smStatus_t rc = send(0x80U, 0x05U, 0x00U, 0x00U, c, 12U + n, r, rn);
    cv_secure_zeroize(c, sizeof(c));
    return rc;
}

static bool reopen(void) { g_open = false; return ready(); }
/* A command without the channel, as somebody with wires on the bus would send it.
 * 1 = the chip refused it, 0 = it answered, -1 = no clear result. */
static int plain_refused(void)
{
    static const uint8_t select[] = { 0x00U, 0xA4U, 0x04U, 0x00U, 16U, 0xA0U, 0U, 0U, 3U, 0x96U, 0x54U, 0x53U, 0U, 0U, 0U, 1U, 3U, 0U, 0U, 0U, 0U, 0U };
    const uint8_t q[4] = { 0x41U, 2U, 0U, 8U };
    size_t n = sizeof(g_s.apdu_buffer);
    int rc = -1;
    g_open = false;                                    /* the next command opens the channel again */
    pin_write(GPIOB, 15U, false); sys_delay_ms(3U);
    pin_write(GPIOB, 15U, true);  sys_delay_ms(10U);
    memset(&g_s, 0, sizeof(g_s));
    if (smComT1oI2C_Init(&g_s.conn_context, NULL) != SM_OK ||
        smComT1oI2C_Open(g_s.conn_context, ESE_MODE_NORMAL, 0x00U, g_s.apdu_buffer, &n) != SM_OK) { return -1; }
    memcpy(g_s.apdu_buffer, select, sizeof(select));
    n = sizeof(g_s.apdu_buffer);
    if (smComT1oI2C_TransceiveRaw(g_s.conn_context, g_s.apdu_buffer, sizeof(select), g_s.apdu_buffer, &n) == SM_OK &&
        n >= 2U && g_s.apdu_buffer[n - 2U] == 0x90U && g_s.apdu_buffer[n - 1U] == 0U) {
        smStatus_t s = send(0x80U, 0x04U, 0x00U, 0x49U, q, 4U, NULL, NULL);
        rc = (s == SM_OK) ? 0 : ((s == 0x6982U || s == 0x6985U || s == 0x6986U) ? 1 : -1);
    }
    g_open = false;
    return rc;
}
/*
 * SetPlatformSCPRequest (AN12413), with the user the applet reserves for it. Its value
 * comes from the channel keys, so this can be repeated after a power cut, and undone by
 * nobody else. Believes only a plain command that is refused.
 */
#define ID_CHANNEL 0x7FFF0207U
int se050_require_channel(void)
{
    static const uint8_t tag[] = "Azael-SE050-channel-v1";
    uint8_t h[32], c[40], r[16], sid[8];
    size_t rn = sizeof(r), p = 0U;
    int rc = plain_refused();
    if (rc != 0) { return (rc == 1 && reopen()) ? 0 : -1; }
    rc = -1;
    if (!ready() || mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), g_keys[0], sizeof(g_keys), tag, sizeof(tag) - 1U, h) != 0) { return -1; }
    uint8_t q[6] = { 0x41U, 4U };
    put32(q + 2, ID_CHANNEL);
    if (send(0x80U, 0x04U, 0x00U, 0x27U, q, 6U, r, &rn) != SM_OK || rn != 3U) { goto out; }
    if (r[2] != 1U) {
        c[p++] = 0x11U; c[p++] = 9U; p += policy(c + p, ID_CHANNEL, POLICY_OBJ_ALLOW_DELETE);
        c[p++] = 0x41U; c[p++] = 4U; put32(c + p, ID_CHANNEL); p += 4U;
        c[p++] = 0x42U; c[p++] = 16U; memcpy(c + p, h, 16U); p += 16U;
        if (send(0x80U, 0x41U, 0x07U, 0x00U, c, p, NULL, NULL) != SM_OK) { goto out; }
    }
    rn = sizeof(r);
    if (send(0x80U, 0x04U, 0x00U, 0x1BU, q, 6U, r, &rn) != SM_OK || rn != 10U || r[0] != 0x41U || r[1] != 8U) { goto out; }
    memcpy(sid, r + 2, 8U);
    const uint8_t login[7] = { 0x80U, 0x04U, 0x00U, 0x2CU, 18U, 0x41U, 16U }, must[8] = { 0x80U, 0x04U, 0x00U, 0x52U, 3U, 0x41U, 1U, 1U };
    memcpy(c, login, 7U); memcpy(c + 7, h, 16U);
    if (in_session(sid, c, 23U, NULL, NULL) == SM_OK && in_session(sid, must, sizeof(must), NULL, NULL) == SM_OK &&
        plain_refused() == 1 && reopen()) { rc = 0; }
out:
    if (rc != 0) { g_open = false; }
    cv_secure_zeroize(h, sizeof(h)); cv_secure_zeroize(c, sizeof(c));
    return rc;
}

int se050_enroll(uint32_t obj, const uint8_t *pin_key, size_t n)
{
    uint8_t c[96], secret[32], a[32], uid[16];
    size_t p;
    int rc = -1;
    if (!ready() || cv_platform_random(secret, 32U) != 0 || se050_random(a, 32U) != 0) { return -1; }
    for (unsigned i = 0U; i < 32U; i++) { secret[i] ^= a[i]; }
    user_id(pin_key, n, uid);

    /* U: the only right granted is to delete it after entering this same PIN. */
    p = 0U; c[p++] = 0x11U; c[p++] = 9U; p += policy(c + p, ID_U(obj), POLICY_OBJ_ALLOW_DELETE);
    c[p++] = 0x12U; c[p++] = 2U; c[p++] = 0U; c[p++] = CV_PIN_MAX_ATTEMPTS;
    c[p++] = 0x41U; c[p++] = 4U; put32(c + p, ID_U(obj)); p += 4U;
    c[p++] = 0x42U; c[p++] = 16U; memcpy(c + p, uid, 16U); p += 16U;
    if (send(0x80U, 0x41U, 0x07U, 0x00U, c, p, NULL, NULL) != SM_OK) { goto out; }

    /* S: reading needs a session opened with U; anyone may delete it. */
    p = 0U; c[p++] = 0x11U; c[p++] = 18U;
    p += policy(c + p, ID_U(obj), POLICY_OBJ_ALLOW_READ);
    p += policy(c + p, 0U, POLICY_OBJ_ALLOW_DELETE);
    c[p++] = 0x41U; c[p++] = 4U; put32(c + p, ID_S(obj)); p += 4U;
    c[p++] = 0x43U; c[p++] = 2U; c[p++] = 0U; c[p++] = 32U;
    c[p++] = 0x44U; c[p++] = 32U; memcpy(c + p, secret, 32U); p += 32U;
    if (send(0x80U, 0x01U, 0x06U, 0x00U, c, p, NULL, NULL) == SM_OK) { rc = 0; }
out:
    cv_secure_zeroize(c, sizeof(c)); cv_secure_zeroize(secret, sizeof(secret));
    cv_secure_zeroize(a, sizeof(a)); cv_secure_zeroize(uid, sizeof(uid));
    return rc;
}

/* One value under tag 0x41, short or long length form. */
static int value(const uint8_t *r, size_t rn, uint8_t *out, size_t max, size_t *n)
{
    size_t h = (rn >= 4U && r[1] == 0x82U) ? 4U : ((rn >= 3U && r[1] == 0x81U) ? 3U : 2U);
    if (rn < h || r[0] != 0x41U || rn - h > max || r[h - 1U] != (uint8_t)(rn - h)) { return -1; }
    memcpy(out, r + h, rn - h);
    *n = rn - h;
    return 0;
}
/* Opens a session with the PIN and reads one file in it. 1 = PIN refused. */
static int read_with_pin(uint32_t obj, const uint8_t *pin_key, size_t n, uint32_t file, uint8_t *out, size_t len)
{
    uint8_t q[6] = { 0x41U, 4U }, sid[8], v[5U + 18U], rd[5U + 10U], r[BOX_MAX + 16U];
    size_t sn, rn, got_len = 0U;
    int rc = -1;
    bool got = false;
    if (len > BOX_MAX) { return -1; }
    put32(q + 2, ID_U(obj));
    /* No PIN has been sent yet, so a second try on a freshly reset chip costs nothing. */
    for (unsigned t = 0U; t < 2U && !got; t++) {
        sn = sizeof(r);
        got = ready() && send(0x80U, 0x04U, 0x00U, 0x1BU, q, 6U, r, &sn) == SM_OK && sn == 10U && r[0] == 0x41U && r[1] == 8U;
        if (!got) { g_open = false; }
    }
    if (!got) { return -1; }
    memcpy(sid, r + 2, 8U);

    v[0] = 0x80U; v[1] = 0x04U; v[2] = 0x00U; v[3] = 0x2CU; v[4] = 18U; v[5] = 0x41U; v[6] = 16U;
    user_id(pin_key, n, v + 7);
    smStatus_t s = in_session(sid, v, sizeof(v), NULL, NULL);
    cv_secure_zeroize(v, sizeof(v));
    if (s != SM_OK) {
        /* The chip has room for two sessions, and one that was refused cannot be closed.
         * Only a reset frees it: the next command resets the chip and opens a new channel. */
        g_open = false;
        return (s == SM_NOT_OK) ? -1 : 1;              /* the chip answered: wrong PIN */
    }

    rd[0] = 0x80U; rd[1] = 0x02U; rd[2] = 0x00U; rd[3] = 0x00U; rd[4] = 10U;
    rd[5] = 0x41U; rd[6] = 4U; put32(rd + 7, file); rd[11] = 0x43U; rd[12] = 2U; rd[13] = 0U; rd[14] = (uint8_t)len;
    rn = sizeof(r);
    if (in_session(sid, rd, sizeof(rd), r, &rn) == SM_OK && value(r, rn, out, len, &got_len) == 0 && got_len == len) { rc = 0; }
    cv_secure_zeroize(r, sizeof(r));
    const uint8_t cl[4] = { 0x80U, 0x04U, 0x00U, 0x1CU };
    if (in_session(sid, cl, 4U, NULL, NULL) != SM_OK) { g_open = false; }
    return rc;
}
int se050_derive(uint32_t obj, const uint8_t *pin_key, size_t n, uint8_t out[32])
{
    uint8_t s[32];
    int rc = read_with_pin(obj, pin_key, n, ID_S(obj), s, sizeof(s));
    if (rc == 0 && mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), s, 32U, pin_key, n, out) != 0) { rc = -1; }
    cv_secure_zeroize(s, sizeof(s));
    return rc;
}
int se050_box_put(uint32_t obj, const uint8_t *in, size_t len)
{
    uint8_t c[40U + BOX_MAX];
    size_t p = 0U;
    if (len == 0U || len > BOX_MAX || (len % 16U) != 0U || !ready()) { return -1; }
    c[p++] = 0x11U; c[p++] = 18U;                      /* the same rules as for S; nobody may write it again */
    p += policy(c + p, ID_U(obj), POLICY_OBJ_ALLOW_READ);
    p += policy(c + p, 0U, POLICY_OBJ_ALLOW_DELETE);
    c[p++] = 0x41U; c[p++] = 4U; put32(c + p, ID_BOX(obj)); p += 4U;
    c[p++] = 0x43U; c[p++] = 2U; c[p++] = 0U; c[p++] = (uint8_t)len;
    c[p++] = 0x44U;
    if (len > 127U) { c[p++] = 0x81U; }
    c[p++] = (uint8_t)len; memcpy(c + p, in, len); p += len;
    return (send(0x80U, 0x01U, 0x06U, 0x00U, c, p, NULL, NULL) == SM_OK) ? 0 : -1;
}
int se050_box_get(uint32_t obj, const uint8_t *pin_key, size_t n, uint8_t *out, size_t len)
{
    /* Only after the PIN was accepted, so a second try cannot use one up. */
    for (unsigned t = 0U; t < 2U; t++) {
        int rc = read_with_pin(obj, pin_key, n, ID_BOX(obj), out, len);
        if (rc == 0) { return 0; }
        if (rc == 1) { break; }
        g_open = false;
    }
    return -1;
}
static bool forget_one(uint32_t id)
{
    uint8_t c[6] = { 0x41U, 4U }, r[8];
    put32(c + 2, id);
    for (unsigned t = 0U; t < 3U; t++) {
        size_t rn = sizeof(r);
        if (!ready()) { continue; }
        (void)send(0x80U, 0x04U, 0x00U, 0x28U, c, 6U, NULL, NULL);
        /* Believe only the chip's own answer that the object is gone. */
        if (ready() && send(0x80U, 0x04U, 0x00U, 0x27U, c, 6U, r, &rn) == SM_OK && rn == 3U && r[0] == 0x41U && r[2] == 2U) { return true; }
    }
    return false;
}
int se050_used(uint32_t obj)
{
    uint8_t c[6] = { 0x41U, 4U }, r[8];
    size_t rn = sizeof(r);
    put32(c + 2, ID_U(obj));
    if (!ready() || send(0x80U, 0x04U, 0x00U, 0x27U, c, 6U, r, &rn) != SM_OK || rn != 3U || r[0] != 0x41U) { return -1; }
    return (r[2] == 1U) ? 1 : ((r[2] == 2U) ? 0 : -1);
}
int se050_forget(uint32_t obj)
{
    bool s = forget_one(ID_S(obj)), box = forget_one(ID_BOX(obj));    /* S first: without it the box is noise */
    return (s && box) ? 0 : -1;
}

#define ID_IDENTITY 0x44000001U
int se050_identity_make(void)
{
    uint8_t q[6] = { 0x41U, 4U }, r[8], c[32];
    size_t rn = sizeof(r), p = 0U;
    if (!ready()) { return -1; }
    put32(q + 2, ID_IDENTITY);
    if (send(0x80U, 0x04U, 0x00U, 0x27U, q, 6U, r, &rn) != SM_OK || rn != 3U) { return -1; }
    if (r[2] == 1U) { return 0; }
    /* Anyone may read the public half and ask for signatures. Nobody may delete or overwrite it. */
    c[p++] = 0x11U; c[p++] = 9U; p += policy(c + p, 0U, POLICY_OBJ_ALLOW_SIGN | POLICY_OBJ_ALLOW_READ);
    c[p++] = 0x41U; c[p++] = 4U; put32(c + p, ID_IDENTITY); p += 4U;
    c[p++] = 0x42U; c[p++] = 1U; c[p++] = 0x03U;       /* NIST P-256, key made by the chip */
    return (send(0x80U, 0x01U, 0x61U, 0x00U, c, p, NULL, NULL) == SM_OK) ? 0 : -1;
}
int se050_identity_public(uint8_t out[65])
{
    uint8_t q[6] = { 0x41U, 4U }, r[80];
    size_t rn = sizeof(r), n = 0U;
    if (!ready()) { return -1; }
    put32(q + 2, ID_IDENTITY);
    if (send(0x80U, 0x02U, 0x00U, 0x00U, q, 6U, r, &rn) != SM_OK || value(r, rn, out, 65U, &n) != 0) { return -1; }
    return (n == 65U && out[0] == 4U) ? 0 : -1;
}
int se050_identity_sign(const uint8_t hash[32], uint8_t *der, size_t *n)
{
    uint8_t c[6U + 3U + 34U] = { 0x41U, 4U }, r[90];
    size_t rn = sizeof(r);
    if (!ready()) { return -1; }
    put32(c + 2, ID_IDENTITY);
    c[6] = 0x42U; c[7] = 1U; c[8] = 0x21U;             /* ECDSA over a SHA-256 hash */
    c[9] = 0x43U; c[10] = 32U; memcpy(c + 11, hash, 32U);
    if (send(0x80U, 0x03U, 0x0CU, 0x09U, c, sizeof(c), r, &rn) != SM_OK) { return -1; }
    return value(r, rn, der, *n, n);
}
