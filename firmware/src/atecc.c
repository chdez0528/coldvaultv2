#include "atecc_frame.h"
#include "cv_board.h"
#include "cv_hal.h"

static int wake(void)
{
    static const uint8_t ok[4] = { 0x04U, 0x11U, 0x33U, 0x43U };
    uint8_t r[4];
    (void)i2c_write(I2C2, 0x00U, NULL, 0U);            /* holds SDA low > 60 us */
    sys_delay_us(2000U);
    if (i2c_read(I2C2, CV_ATECC_ADDR, r, 4U) != 0) { return -1; }
    for (unsigned i = 0U; i < 4U; i++) { if (r[i] != ok[i]) { return -1; } }
    return 0;
}
static int command(uint8_t op, uint8_t p1, uint16_t p2, uint32_t exec_ms, uint8_t *resp, size_t n)
{
    uint8_t c[8] = { 0x03U, 7U, op, p1, (uint8_t)p2, (uint8_t)(p2 >> 8), 0U, 0U };
    uint16_t crc = atecc_crc(c + 1, 5U);
    c[6] = (uint8_t)crc; c[7] = (uint8_t)(crc >> 8);
    int rc = wake();
    if (rc == 0) { rc = i2c_write(I2C2, CV_ATECC_ADDR, c, sizeof(c)); }
    if (rc == 0) {
        sys_delay_ms(exec_ms);
        rc = i2c_read(I2C2, CV_ATECC_ADDR, resp, n);
    }
    if (rc == 0) { rc = atecc_check(resp, n); }
    const uint8_t idle = 0x02U;
    (void)i2c_write(I2C2, CV_ATECC_ADDR, &idle, 1U);
    return rc;
}
int atecc_info(uint8_t rev[4])
{
    uint8_t r[7];
    if (command(0x30U, 0U, 0U, 5U, r, sizeof(r)) != 0) { return -1; }
    memcpy(rev, r + 1, 4U);
    return 0;
}
int atecc_config_locked(bool *locked)
{
    uint8_t r[7];                                      /* config word 0x15 = bytes 84..87 */
    if (command(0x02U, 0U, 0x15U, 5U, r, sizeof(r)) != 0) { return -1; }
    *locked = (r[1 + 3] == 0x00U);                     /* byte 87 LockConfig */
    return 0;
}
int atecc_random(uint8_t out[32])
{
    bool locked = false;
    uint8_t r[35];
    /* Before the config zone is locked, Random returns a fixed pattern. */
    if (atecc_config_locked(&locked) != 0 || !locked) { return -1; }
    if (command(0x1BU, 0U, 0U, 30U, r, sizeof(r)) != 0) { return -1; }
    memcpy(out, r + 1, 32U);
    return 0;
}
