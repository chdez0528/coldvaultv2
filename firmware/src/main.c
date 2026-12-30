/* Board bring-up self-test. Holds no keys, creates no seed, signs nothing. */
#include "cv_board.h"
#include "cv_hal.h"
#define WHITE 0xFFFFU
#define GREEN 0x07E0U
#define RED   0xF800U
#define AMBER 0xFD20U

static void row(unsigned n, const char *name, const char *val, uint16_t col)
{
    lcd_text(6U, 44U + n * 22U, 2U, name, WHITE, 0U);
    lcd_text(114U, 44U + n * 22U, 2U, val, col, 0U);
}
static void pass(unsigned n, const char *name, bool ok) { row(n, name, ok ? "OK      " : "FAIL    ", ok ? GREEN : RED); }

int main(void)
{
    sys_init();
    board_init();
    lcd_init();
    lcd_text(6U, 6U, 2U, "COLDVAULT SELF TEST", AMBER, 0U);
    lcd_text(6U, 26U, 1U, "NOT A WALLET - DO NOT STORE FUNDS", RED, 0U);

    pass(0U, "RNG", rng_init() == 0);
    i2c_init(I2C1); i2c_init(I2C2);
    sys_delay_ms(20U);
    pass(1U, "SE050", i2c_write(I2C1, CV_SE050_ADDR, NULL, 0U) == 0);

    uint8_t rev[4], rnd[32];
    bool locked = false;
    bool found = (atecc_info(rev) == 0) && rev[2] == 0x60U;
    pass(2U, "ATECC", found);
    if (found && atecc_config_locked(&locked) == 0) {
        row(3U, "ATECC CFG", locked ? "LOCKED" : "UNLOCKED", locked ? GREEN : AMBER);
        if (locked) { pass(3U, "ATECC RNG", atecc_random(rnd) == 0); }
    }
    unsigned rdp = rdp_level();
    row(4U, "CHIP LOCK", rdp == 0U ? "OPEN" : (rdp == 1U ? "LEVEL 1" : "LEVEL 2"), rdp == 2U ? GREEN : AMBER);
    row(5U, "RADIO", "OFF", GREEN);

    unsigned stable = 0U, last = 0U;
    uint32_t since = 0U;
    for (;;) {
        unsigned b = buttons_read();
        if (b != last) { last = b; since = sys_ms(); }
        if (sys_ms() - since >= CV_BTN_DEBOUNCE_MS) { stable = b; }
        char s[8] = "- - -";
        if (stable & CV_BTN_SW1) { s[0] = '1'; }
        if (stable & CV_BTN_SW2) { s[2] = '2'; }
        if (stable & CV_BTN_SW3) { s[4] = '3'; }
        row(6U, "BUTTONS", s, WHITE);
        row(7U, "USB 5V", usb_power_present() ? "YES" : "NO ", WHITE);
        sys_delay_ms(20U);
    }
}
