/* Azael device firmware: brings up the board, then runs core/app. */
#include "cv_app.h"
#include "cv_board.h"
#include "cv_chips.h"
#include "cv_entropy_bip39.h"
#include "cv_gfx.h"
#include "cv_hal.h"
#include "cv_layout.h"
#include "cv_radio.h"
#include "cv_wallet_fsm.h"
#include "mbedtls/sha256.h"
#include "slh_dsa.h"
#include <sodium/crypto_sign_ed25519.h>

extern const uint8_t cv_genuine_key[32];   /* certifies identities; not the update key */
extern const uint8_t cv_genuine_slh_key[32];

#define WHITE 0xFFFFU
#define AMBER 0xFD20U
#define RED   0xF9A6U
#define GREEN 0x4EE9U
#define SCREEN_OFF_MS 90000U

uintptr_t __stack_chk_guard = 0x5AC3F00DU;
void __stack_chk_fail(void) { sys_restart(); }

static cv_device_t g_dev __attribute__((section(".secret")));

/* ------------------------------------------------------------- libraries */
void random_buffer(uint8_t *o, size_t n) { if (cv_platform_random(o, n) != 0) { sys_restart(); } }
void randombytes_buf(void *const o, const size_t n) { random_buffer(o, n); }

/* --------------------------------------------------------- vault hardware */
/* The SE050's slot in use. The vault record says which one is the wallet's; the device
 * state keeps the highest one known, only to know where to look for a free number. */
static uint32_t g_slot;
static int se_derive(const uint8_t *k, size_t n, uint8_t out[32]) { return se050_derive(g_slot, k, n, out); }
static uint32_t se_slot(void) { return g_slot; }
static void se_select(uint32_t slot)
{
    g_slot = slot;
    if (slot <= g_dev.pin_object) { return; }
    cv_device_t d = g_dev;
    d.pin_object = slot;
    if (store_save(STORE_DEVICE, &d, sizeof(d)) == 0) { g_dev = d; }
    cv_secure_zeroize(&d, sizeof(d));
}
static int se_enroll(const uint8_t *k, size_t n)
{
    /* Every PIN gets a new number. A PIN object can never be erased, so one that exists
     * marks its number as used, also after a power cut: then only its secrets go. */
    uint32_t slot = (g_slot > g_dev.pin_object) ? g_slot : g_dev.pin_object;
    for (unsigned t = 0U; t < 64U; t++) {
        int used = se050_used(++slot);
        if (used < 0 || (used == 1 && se050_forget(slot) != 0)) { return -1; }
        if (used == 1) { continue; }
        if (se050_enroll(slot, k, n) != 0) { (void)se050_forget(slot); return -1; }
        g_slot = slot;
        return 0;
    }
    return -1;
}
static int at_derive(const uint8_t *k, size_t n, uint8_t out[32]) { return (n == 32U) ? atecc_mac(k, out) : -1; }
static int box_put(const uint8_t *in, size_t n) { return se050_box_put(g_slot, in, n); }
static int box_get(const uint8_t *k, size_t kn, uint8_t *out, size_t n) { return se050_box_get(g_slot, k, kn, out, n); }
static int counter_read(uint32_t *v) { return atecc_counter(false, v); }
static int counter_inc(uint32_t *v) { return atecc_counter(true, v); }
static int chips_wipe(void) { return se050_forget(g_slot); }
static int se_ready(void) { uint8_t r[8]; return se050_random(r, sizeof(r)); }
static int device_uid(uint8_t out[8])
{
    uint8_t d[32];
    if (mbedtls_sha256((const uint8_t *)UID_BASE, 12U, d, 0) != 0) { return -1; }
    memcpy(out, d, 8U);
    return 0;
}
static int v_load(void *o, size_t *n) { return store_load(STORE_VAULT, o, *n); }
static int v_save(const void *o, size_t n) { return store_save(STORE_VAULT, o, n); }
static int v_erase(void) { return store_erase(STORE_VAULT); }
static const cv_trng_hal_t g_rng = { se050_random, atecc_random };
static const cv_vault_hal_t g_hal = { se_derive, at_derive, counter_read, counter_inc, chips_wipe, device_uid,
                                      sys_ms64, &g_rng, v_load, v_save, v_erase, se_enroll, se_ready,
                                      session_key_put, session_key_get, session_key_drop, box_put, box_get, se_slot, se_select, se050_forget };

static void enter_update(void)
{
    volatile uint32_t *f = (volatile uint32_t *)BOOT_FLAG_ADDR;
    f[0] = BOOT_FLAG_A; f[1] = BOOT_FLAG_B;
    __DSB();
    sys_restart();
}
/* ---------------------------------------------------------- genuine check */
/* Bound to a context string, so that this key can never be made to sign anything else. */
static int tagged(const char *tag, const uint8_t *a, size_t an, const uint8_t *b, size_t bn, uint8_t out[32])
{
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    int rc = mbedtls_sha256_starts(&c, 0) | mbedtls_sha256_update(&c, (const uint8_t *)tag, strlen(tag)) |
             mbedtls_sha256_update(&c, a, an) | mbedtls_sha256_update(&c, b, bn) | mbedtls_sha256_finish(&c, out);
    mbedtls_sha256_free(&c);
    return rc;
}
static int identity(const uint8_t nonce[32], uint8_t o[CV_IDENTITY_MAX], size_t *n)
{
    uint8_t h[32];
    size_t sn = CV_IDENTITY_MAX - 138U;
    if (device_uid(o) != 0 || se050_identity_public(o + 8) != 0) { return -1; }
    o[73] = (g_dev.certified == 1U) ? 1U : 0U;
    memcpy(o + 74, g_dev.cert, 64U);
    if (tagged("ColdVault genuine check v1", o, 8U, nonce, 32U, h) != 0 || se050_identity_sign(h, o + 138, &sn) != 0) { return -1; }
    *n = 138U + sn;
    return 0;
}
static cv_app_platform_t g_pf;
static int cert_write(uint32_t at, const uint8_t *in, size_t n)
{
    static _Alignas(16) uint8_t b[CV_CERT_PART];
    if (g_dev.certified == 1U || n > sizeof(b) || (at == 0U && flash_erase_page(FL_CERT) != 0)) { return -1; }
    for (uint32_t i = 0U; i < n; i++) { if (((const uint8_t *)FL_CERT)[at + i] != 0xFFU) { return -1; } }   /* begin again with part 0 */
    memcpy(b, in, n);
    return flash_write(FL_CERT + at, b, n);
}
static int certify(const uint8_t cert[64])
{
    static const uint8_t ctx[] = "ColdVault device";
    uint8_t id[8], key[65], h[32];
    if (g_dev.certified == 1U || device_uid(id) != 0 || se050_identity_public(key) != 0 ||
        tagged("ColdVault device v1", id, 8U, key, 65U, h) != 0 ||
        crypto_sign_ed25519_verify_detached(cert, h, 32U, cv_genuine_key) != 0 ||
        slh_verify(h, 32U, (const uint8_t *)FL_CERT, CV_CERT_SLH, ctx, sizeof(ctx) - 1U, cv_genuine_slh_key, &slh_dsa_sha2_128s) != 1) { return -1; }
    cv_device_t d = g_dev;
    memcpy(d.cert, cert, 64U);
    d.certified = 1U;
    int rc = store_save(STORE_DEVICE, &d, sizeof(d));
    if (rc == 0) { g_dev = d; g_pf.notice = NULL; }
    cv_secure_zeroize(&d, sizeof(d));
    return rc;
}
static int pairs_load(void *o, size_t n) { return store_load(STORE_RADIO, o, n); }
static int pairs_save(const void *i, size_t n) { return store_save(STORE_RADIO, i, n); }
static cv_app_platform_t g_pf = {
    .vault = &g_hal, .send_packet = usb_send, .simulated = false,
#ifdef CV_RELEASE
    .notice = NULL,
#else
#ifdef CV_ALARM_OFF
    .notice = "TEST BUILD, ALARM OFF. Not locked, not for real money.",
#else
    .notice = "DEVELOPMENT BUILD. Not locked, not for real money.",
#endif
#endif
    .radio = radio_power, .radio_send = radio_send, .radio_drop = radio_drop, .pairs_load = pairs_load, .pairs_save = pairs_save,
    .enter_update = enter_update, .identity = identity, .certify = certify,
    .cert = (const uint8_t *)FL_CERT, .cert_write = cert_write
};

/* --------------------------------------------------------- plain screens */
static void screen(const char *title, uint16_t c, const char *text, const char *foot)
{
    cv_gfx_clear(0U);
    cv_gfx_center(12, 2, title, c);
    (void)cv_gfx_wrap(18, 56, 2, 208, text, WHITE);
    if (foot != NULL) { cv_gfx_center(224, 1, foot, WHITE); }
    lcd_show(cv_fb);
}
static void __attribute__((noreturn)) stop(const char *text)
{
    screen("Stopped", RED, text, "hold > at start to update");
    for (;;) { sys_delay_ms(1000U); }
}
static void hold_ok(uint32_t ms)
{
    while (buttons_read() != 0U) { sys_delay_ms(20U); }
    uint32_t t = sys_ms();
    for (;;) { if (buttons_read() != CV_BTN_SW2) { t = sys_ms(); } if (sys_ms() - t >= ms) { return; } sys_delay_ms(10U); }
}

/* --------------------------------------------------------- factory setup */
static void save_device(void) { if (store_save(STORE_DEVICE, &g_dev, sizeof(g_dev)) != 0) { stop("Flash write failed."); } }
static void factory(void)
{
    if (g_dev.stage == 0U) {
        screen("Factory setup", AMBER, "Gives both security chips their own keys. This cannot be undone.", "hold OK to start");
        hold_ok(3000U);
        /* Channel keys from this chip's generator, whitened with the SE050's. */
        uint8_t a[48];
        if (cv_platform_random((uint8_t *)g_dev.scp, 48U) != 0 || se050_open(se050_factory_keys) != 0 || se050_random(a, 48U) != 0) {
            stop("SE050 does not answer to its factory keys.");
        }
        for (unsigned i = 0U; i < 48U; i++) { ((uint8_t *)g_dev.scp)[i] ^= a[i]; }
        cv_secure_zeroize(a, sizeof(a));
        g_dev.stage = 1U;
        save_device();                                 /* saved before the chip learns them */
    }
    screen("Factory setup", AMBER, "Working. Keep the power on.", NULL);
    if (g_dev.stage == 1U) {
        /* After a power cut the chip may already have the new keys. */
        if (se050_open((const uint8_t (*)[16])g_dev.scp) != 0 &&
            (se050_replace_keys(se050_factory_keys, (const uint8_t (*)[16])g_dev.scp) != 0 ||
             se050_open((const uint8_t (*)[16])g_dev.scp) != 0)) { stop("The SE050 keys could not be replaced."); }
        g_dev.stage = 2U;
        save_device();
    }
    if (g_dev.stage == 2U) {
        uint8_t k[32], b[32];
        if (cv_platform_random(k, 32U) != 0 || se050_random(b, 32U) != 0) { stop("Random generator failed."); }
        for (unsigned i = 0U; i < 32U; i++) { k[i] ^= b[i]; }
        int rc = atecc_setup(k);
        cv_secure_zeroize(k, sizeof(k)); cv_secure_zeroize(b, sizeof(b));
        if (rc != 0) { stop("The ATECC608B could not be set up."); }
        g_dev.stage = 3U;
        save_device();
    }
    if (g_dev.stage == 3U) {
        if (se050_identity_make() != 0) { stop("The device identity could not be made."); }
        g_dev.stage = 4U;
        save_device();
    }
}
#if defined(CV_RELEASE) || defined(CV_CHANNEL_REQUIRED)
static void require_channel(void)
{
    if (se050_require_channel() != 0) {
        if (flash_is_sealed()) { return; }             /* with its owner already: as safe as it was, tried again next time */
        stop("The SE050 still answers without its channel. Do not use this unit.");
    }
    g_dev.stage = 5U;
    save_device();
}
#endif
#ifdef CV_RELEASE
static void seal(void)
{
    if (flash_is_sealed()) { return; }
    screen("Seal device", RED, "Locks the bootloader and debug port for good. Only signed updates work after this.", "hold OK to seal");
    hold_ok(5000U);
    screen("Seal device", AMBER, "Sealing.", NULL);
    (void)flash_seal();                                /* restarts on success */
    stop("Sealing failed. Do not ship this unit.");
}
#endif

/* ------------------------------------------------------------------ main */
void usb_received(const uint8_t p[64]) { cv_app_rx(p); }

int main(void)
{
    sys_init();
    sys_mpu();
    board_init();
    if (rng_init() == 0) { (void)cv_platform_random((uint8_t *)&__stack_chk_guard, sizeof(__stack_chk_guard)); }
    lcd_init();
    i2c_init(I2C1);
    i2c_init(I2C2);
    uint8_t probe[4];
    if (cv_platform_random(probe, 4U) != 0) { stop("The random generator failed."); }

    g_pf.alarm = tamper_reason();
    if (g_pf.alarm == NULL) { tamper_arm(); }          /* after an alarm only once unlocked: no endless restarts */
    int rc = store_load(STORE_DEVICE, &g_dev, sizeof(g_dev));
    if (rc < 0) { stop("The device keys are damaged."); }
    if (rc == 1) { memset(&g_dev, 0, sizeof(g_dev)); }
    if (g_dev.stage < 4U) { factory(); }
    g_slot = g_dev.pin_object;
#if defined(CV_RELEASE) || defined(CV_CHANNEL_REQUIRED)
    if (g_dev.stage < 5U) {
        if (se050_open((const uint8_t (*)[16])g_dev.scp) != 0) { stop("Security chip SE050 failed its check."); }
        require_channel();
    }
#endif
#ifdef CV_RELEASE
    /* Certified after it was sealed, so a certified unit that looks open is under attack. */
    if (g_dev.certified == 1U && !flash_is_sealed()) { stop("This unit is no longer sealed. Do not use it."); }
    seal();
#endif
    if (se050_open((const uint8_t (*)[16])g_dev.scp) != 0) { stop("Security chip SE050 failed its check."); }
    if (atecc_check_setup() != 0) { stop("Security chip ATECC608B failed its check."); }

#ifdef CV_RELEASE
    if (g_dev.certified != 1U) { g_pf.notice = "FACTORY: not certified yet. Do not ship."; }
#endif
    (void)cv_app_init(&g_pf);
    usb_start();

    unsigned raw = 0U, stable = 0U;
    uint32_t since = sys_ms(), tick = sys_ms(), awake = sys_ms();
    bool screen_on = true, swallow = false, off = false;
    for (;;) {
        usb_poll();
        radio_poll();
        uint32_t now = sys_ms();
        if (now - tick >= 10U) {
            tick = now;
            unsigned b = buttons_read();
            if (b != raw) { raw = b; since = now; }
            if (raw != stable && now - since >= CV_BTN_DEBOUNCE_MS) {
                unsigned ch = raw ^ stable;
                stable = raw;
                awake = now;
                if (!screen_on && !cv_app_is_off()) { lcd_power(true); screen_on = true; swallow = true; lcd_show(cv_fb); }
                if (!swallow) {                        /* the press that wakes the screen does nothing else */
                    if (ch & CV_BTN_SW1) { cv_app_key(CV_KEY_LEFT, (stable & CV_BTN_SW1) != 0U); }
                    if (ch & CV_BTN_SW2) { cv_app_key(CV_KEY_OK, (stable & CV_BTN_SW2) != 0U); }
                    if (ch & CV_BTN_SW3) { cv_app_key(CV_KEY_RIGHT, (stable & CV_BTN_SW3) != 0U); }
                }
                if (stable == 0U) { swallow = false; }
            }
            cv_app_tick();
        }
        bool drew = cv_app_take_dirty();
        if (cv_app_is_off()) {
            /* No power switch on the board: dark, off the USB bus, chip powered down, asleep. */
            if (!off) { off = true; lcd_power(false); screen_on = false; usb_connect(false); se050_sleep(); }
        } else if (off) {
            off = false;
            usb_connect(true);
            drew = true;
        }
        if (drew && !off) {
            awake = sys_ms();
            if (!screen_on) { lcd_power(true); screen_on = true; }
            lcd_show(cv_fb);
        }
        if (screen_on && cv_app_can_sleep() && sys_ms() - awake >= SCREEN_OFF_MS) { lcd_power(false); screen_on = false; }
        if (!screen_on && (off || !usb_power_present()) && cv_app_can_sleep() && !cv_app_radio_on() && buttons_read() == 0U) {
            se050_sleep();
            sys_stop_until_key(off);
        }
        __WFI();
    }
}
