/*
 * ATECC608B: random numbers, the PIN try counter, and one secret key (slot 0)
 * that never leaves the chip and ties a wallet to this board.
 */
#include "atecc_frame.h"
#include "cv_board.h"
#include "cv_chips.h"
#include "cv_entropy_bip39.h"
#include "cv_hal.h"

static int wake(void)
{
    static const uint8_t ok[4] = { 0x04U, 0x11U, 0x33U, 0x43U };
    uint8_t r[4];
    (void)i2c_write(I2C2, 0x00U, NULL, 0U);            /* holds SDA low > 60 us */
    sys_delay_us(2000U);
    if (i2c_read(I2C2, CV_ATECC_ADDR, r, 4U) != 0) { return -1; }
    return (memcmp(r, ok, 4U) == 0) ? 0 : -1;
}
static int once(uint8_t op, uint8_t p1, uint16_t p2, const uint8_t *d, size_t dn, uint32_t ms, uint8_t *r, size_t n)
{
    uint8_t c[8U + 32U];
    c[0] = 0x03U; c[1] = (uint8_t)(7U + dn); c[2] = op; c[3] = p1; c[4] = (uint8_t)p2; c[5] = (uint8_t)(p2 >> 8);
    if (dn > 0U) { memcpy(c + 6, d, dn); }
    uint16_t crc = atecc_crc(c + 1, 5U + dn);
    c[6U + dn] = (uint8_t)crc; c[7U + dn] = (uint8_t)(crc >> 8);
    int rc = wake();
    if (rc == 0) { rc = i2c_write(I2C2, CV_ATECC_ADDR, c, 8U + dn); }
    if (rc == 0) {
        sys_delay_ms(ms);
        rc = -1;
        for (unsigned i = 0U; i < 20U && rc != 0; i++) { rc = i2c_read(I2C2, CV_ATECC_ADDR, r, n); if (rc != 0) { sys_delay_ms(5U); } }
    }
    if (rc == 0) { rc = atecc_check(r, n); }
    const uint8_t idle = 0x02U;
    (void)i2c_write(I2C2, CV_ATECC_ADDR, &idle, 1U);
    cv_secure_zeroize(c, sizeof(c));
    return rc;
}
/* n = expected answer length including count and CRC. 4 means a status byte: 0 is success. */
static int cmd(uint8_t op, uint8_t p1, uint16_t p2, const uint8_t *d, size_t dn, uint32_t ms, uint8_t *out, size_t n)
{
    uint8_t r[35];
    int rc = once(op, p1, p2, d, dn, ms, r, n);
    if (rc == 0 && n == 4U) { rc = (r[1] == 0U) ? 0 : -1; }
    else if (rc == 0) { memcpy(out, r + 1, n - 3U); }
    cv_secure_zeroize(r, sizeof(r));
    return rc;
}
static int retry(uint8_t op, uint8_t p1, uint16_t p2, const uint8_t *d, size_t dn, uint32_t ms, uint8_t *out, size_t n)
{
    int rc = -1;
    for (unsigned i = 0U; i < 3U && rc != 0; i++) { rc = cmd(op, p1, p2, d, dn, ms, out, n); }
    return rc;
}
static int config_word(uint16_t w, uint8_t out[4]) { return retry(0x02U, 0x00U, w, NULL, 0U, 1U, out, 7U); }

int atecc_state(bool *config_locked, bool *data_locked)
{
    uint8_t w[4];                                      /* bytes 84..87: .. .. LockValue LockConfig */
    if (config_word(0x15U, w) != 0) { return -1; }
    *data_locked = (w[2] == 0x00U);
    *config_locked = (w[3] == 0x00U);
    return 0;
}
/* Slots 0 and 1: secret, no reads, no writes after locking, MAC use only. */
static const uint8_t SLOTCFG[4] = { 0x80U, 0x80U, 0x80U, 0x80U }, KEYCFG[4] = { 0x1CU, 0x00U, 0x1CU, 0x00U };
int atecc_check_setup(void)
{
    bool c, d;
    uint8_t a[4], b[4];
    if (atecc_state(&c, &d) != 0 || !c || !d || config_word(0x05U, a) != 0 || config_word(0x18U, b) != 0) { return -1; }
    return (memcmp(a, SLOTCFG, 4U) == 0 && memcmp(b, KEYCFG, 4U) == 0) ? 0 : -1;
}
int atecc_setup(const uint8_t key[32])
{
    bool c, d;
    uint8_t a[4], b[4];
    if (atecc_state(&c, &d) != 0) { return -1; }
    if (!c) {
        if (cmd(0x12U, 0x00U, 0x05U, SLOTCFG, 4U, 26U, NULL, 4U) != 0 ||
            cmd(0x12U, 0x00U, 0x18U, KEYCFG, 4U, 26U, NULL, 4U) != 0 ||
            config_word(0x05U, a) != 0 || config_word(0x18U, b) != 0 ||
            memcmp(a, SLOTCFG, 4U) != 0 || memcmp(b, KEYCFG, 4U) != 0) { return -1; }   /* read back before locking */
        if (cmd(0x17U, 0x80U, 0U, NULL, 0U, 32U, NULL, 4U) != 0) { return -1; }
    }
    if (!d) {
        if (cmd(0x12U, 0x82U, 0x0000U, key, 32U, 26U, NULL, 4U) != 0) { return -1; }    /* slot 0 */
        if (cmd(0x17U, 0x81U, 0U, NULL, 0U, 32U, NULL, 4U) != 0) { return -1; }
    }
    return atecc_check_setup();
}
int atecc_random(uint8_t *out, size_t len)
{
    uint8_t r[32];
    if (len > sizeof(r) || retry(0x1BU, 0x00U, 0U, NULL, 0U, 23U, r, 35U) != 0) { return -1; }
    /* An unlocked chip answers FF FF 00 00 ... instead of random data. */
    bool dummy = true;
    for (unsigned i = 0U; i < 32U; i++) { if (r[i] != (((i & 2U) != 0U) ? 0x00U : 0xFFU)) { dummy = false; } }
    if (!dummy) { memcpy(out, r, len); }
    cv_secure_zeroize(r, sizeof(r));
    return dummy ? -1 : 0;
}
int atecc_mac(const uint8_t in[32], uint8_t out[32]) { return retry(0x08U, 0x00U, 0U, in, 32U, 55U, out, 35U); }
int atecc_counter(bool inc, uint32_t *v)
{
    uint8_t r[4];
    /* Never retried: a lost answer may still have counted. */
    if (cmd(0x24U, inc ? 1U : 0U, 0U, NULL, 0U, 25U, r, 7U) != 0) { return -1; }
    *v = (uint32_t)r[0] | ((uint32_t)r[1] << 8) | ((uint32_t)r[2] << 16) | ((uint32_t)r[3] << 24);
    return 0;
}
