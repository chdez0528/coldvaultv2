/*
 * Secure bootloader. Write-protected once the device is sealed.
 *
 *  - Runs the app only if its header is signed and its code matches the header.
 *  - Update screen: hold SW3 (next) while starting, or asked for by the app, or
 *    no valid app. An update is checked, shown with its version, and confirmed
 *    on the device before anything is erased.
 *  - The old app stays in place until the new one is complete and verified in
 *    the staging area. A power cut while installing resumes at the next start.
 *  - Never touches the wallet pages.
 */
#include "cv_board.h"
#include "cv_entropy_bip39.h"
#include "cv_gfx.h"
#include "cv_hal.h"
#include "cv_image.h"
#include "cv_layout.h"
#include "cv_wire_proto.h"
#include "mbedtls/platform_util.h"

#define WHITE 0xFFFFU
#define GREY  0x8C71U
#define AMBER 0xFD20U
#define RED   0xF9A6U
#define GREEN 0x4EE9U
#define CMD_PING   0x0001U
#define CMD_HEADER 0x0043U          /* u32 offset, part of the 9216-byte header, in order */
#define CMD_BEGIN  0x0040U          /* header complete -> ok once confirmed on the device */
#define CMD_CHUNK  0x0041U          /* u32 offset, data (multiple of 16) */
#define CMD_COMMIT 0x0042U
#define CMD_ERROR  0xFFFFU
#define CHUNK_MAX  1024U

uintptr_t __stack_chk_guard = 0x3C96A00DU;
void __stack_chk_fail(void) { sys_restart(); }
void cv_secure_zeroize(void *b, size_t n) { mbedtls_platform_zeroize(b, n); }

typedef struct { uint32_t magic, version, inverse, zero; } floor_t;
static uint32_t floor_get(void)
{
    uint32_t f = 0U;
    for (uint32_t a = FL_FLOOR; a < FL_FLOOR + FL_PAGE; a += 16U) {
        const floor_t *e = (const floor_t *)a;
        if (e->magic == IMG_MAGIC && e->version == ~e->inverse && e->version > f) { f = e->version; }
    }
    return f;
}
static int floor_raise(uint32_t v)
{
    if (v <= floor_get()) { return 0; }
    const floor_t e = { IMG_MAGIC, v, ~v, 0U };
    for (uint32_t a = FL_FLOOR; a < FL_FLOOR + FL_PAGE; a += 16U) {
        const uint32_t *w = (const uint32_t *)a;
        if ((w[0] & w[1] & w[2] & w[3]) == 0xFFFFFFFFU) { return flash_write(a, &e, 16U); }
    }
    return -1;                                         /* 512 raises: not in this device's life */
}

static void screen(const char *title, uint16_t c, const char *text, const char *foot)
{
    cv_gfx_clear(0U);
    cv_gfx_center(12, 2, title, c);
    (void)cv_gfx_wrap(18, 56, 2, 208, text, WHITE);
    if (foot != NULL) { cv_gfx_center(224, 1, foot, WHITE); }
#ifndef CV_RELEASE
    cv_gfx_center(206, 1, "DEVELOPMENT KEY", RED);
#endif
    lcd_show(cv_fb);
}
static char *put_version(char *p, uint32_t v)
{
    for (int s = 16; s >= 0; s -= 8) {
        unsigned n = (v >> s) & 0xFFU;
        if (n >= 100U) { *p++ = (char)('0' + (n / 100U)); }
        if (n >= 10U) { *p++ = (char)('0' + ((n / 10U) % 10U)); }
        *p++ = (char)('0' + (n % 10U));
        if (s != 0) { *p++ = '.'; }
    }
    *p = '\0';
    return p;
}

/* Copies the verified staging image over the app. Safe to repeat from the start. */
static int install(void)
{
    const cv_image_header_t *h = (const cv_image_header_t *)FL_STAGE;
    static _Alignas(16) uint8_t b[FL_PAGE];
    uint32_t total = IMG_HDR + h->size;
    for (uint32_t off = 0U; off < total; off += FL_PAGE) {
        uint32_t n = (total - off < FL_PAGE) ? total - off : FL_PAGE;
        memcpy(b, (const void *)(FL_STAGE + off), n);
        if (flash_erase_page(FL_APP + off) != 0 || flash_write(FL_APP + off, b, n) != 0) { return -1; }
    }
    if (image_ok(FL_APP, floor_get()) != CV_FI_TRUE) { return -1; }
    return floor_raise(((const cv_image_header_t *)FL_APP)->floor);
}

static struct {
    cv_wire_reasm_t rx;
    _Alignas(16) uint8_t header[IMG_HDR];
    bool confirm, receiving, commit, done;
    uint32_t next, size, shown, last, head;
} U;

static void reply(uint16_t cmd, const uint8_t *d, size_t n)
{
    uint8_t pk[4U * CV_WIRE_PKT_SIZE];
    size_t cnt = 0U;
    if (cv_wire_encode_packets(cmd, 0U, d, (uint16_t)n, pk, 4U, &cnt) != CV_WIRE_OK) { return; }
    for (size_t i = 0U; i < cnt; i++) { usb_send(pk + (i * CV_WIRE_PKT_SIZE)); }
}
static void fail(const char *why)
{
    uint8_t b[64];
    size_t n = strlen(why);
    b[0] = 0xFFU;
    memcpy(b + 1, why, n);
    U.confirm = U.receiving = U.commit = false;
    U.head = 0U;
    reply(CMD_ERROR, b, n + 1U);
    screen("Update refused", RED, why, "hold < to restart");
}
static void message(const cv_wire_msg_t *m)
{
    const uint8_t *d = m->payload;
    size_t n = m->payload_len;
    U.last = sys_ms();
    if (m->cmd_id == CMD_PING) {
        const cv_image_header_t *a = (const cv_image_header_t *)FL_APP;
        bool ok = image_header_ok(a, 0U) == CV_FI_TRUE;
        uint32_t v = ok ? a->version : 0U;
        /* Same shape as the app's answer; bit 7 says "update screen". */
        const uint8_t r[14] = { 2U, 0x80U, 0U, (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
        reply(CMD_PING | 0x8000U, r, sizeof(r));
    } else if (m->cmd_id == CMD_HEADER) {
        if (U.confirm || U.commit) { fail("Busy"); return; }
        if (n < 5U) { fail("Unexpected data"); return; }
        uint32_t off = ((uint32_t)d[0] << 24) | ((uint32_t)d[1] << 16) | ((uint32_t)d[2] << 8) | d[3];
        size_t len = n - 4U;
        U.receiving = false;
        if (off == 0U) { U.head = 0U; }
        if (off != U.head || len > IMG_HDR - off) { fail("Data out of order"); return; }
        memcpy(U.header + off, d + 4, len);
        U.head += (uint32_t)len;
        reply(CMD_HEADER | 0x8000U, NULL, 0U);
    } else if (m->cmd_id == CMD_BEGIN) {
        if (U.confirm || U.commit) { fail("Busy"); return; }
        if (n != 0U || U.head != IMG_HDR) { fail("Not an Azael firmware file."); return; }
        U.receiving = false;
        U.head = 0U;
        const cv_image_header_t *h = (const cv_image_header_t *)U.header;
        if (image_header_ok(h, 0U) != CV_FI_TRUE) { fail("This firmware is not signed by the maker."); return; }
        if (h->version < floor_get()) { fail("This firmware is too old for this device."); return; }
        const cv_image_header_t *a = (const cv_image_header_t *)FL_APP;
        char t[128] = "Install version ", *p = t + strlen(t);
        p = put_version(p, h->version);
        if (image_header_ok(a, 0U) == CV_FI_TRUE && h->version < a->version) {
            memcpy(p, "? OLDER than your ", 19U);
            p = put_version(p + 18U, a->version);
            memcpy(p, ". It can have known security holes.", 36U);
            screen("Older version", RED, t, "hold < no      hold OK yes");
        } else {
            memcpy(p, "? Your wallet stays on the device.", 35U);
            screen("Update", AMBER, t, "hold < no      hold OK yes");
        }
        U.confirm = true;
    } else if (m->cmd_id == CMD_CHUNK) {
        if (!U.receiving || n < 20U || n > 4U + CHUNK_MAX || ((n - 4U) % 16U) != 0U) { fail("Unexpected data"); return; }
        uint32_t off = ((uint32_t)d[0] << 24) | ((uint32_t)d[1] << 16) | ((uint32_t)d[2] << 8) | d[3];
        size_t len = n - 4U;
        if (off != U.next || len > U.size - off) { fail("Data out of order"); return; }
        uint32_t a = FL_STAGE + IMG_HDR + off;
        for (uint32_t pg = a & ~(FL_PAGE - 1U); pg < a + len; pg += FL_PAGE) {
            if (pg >= a && flash_erase_page(pg) != 0) { fail("Flash error"); return; }
        }
        static _Alignas(16) uint8_t b[CHUNK_MAX];
        memcpy(b, d + 4, len);
        if (flash_write(a, b, len) != 0) { fail("Flash error"); return; }
        U.next += (uint32_t)len;
        reply(CMD_CHUNK | 0x8000U, NULL, 0U);
        uint32_t w = (U.next / 256U) * 208U / (U.size / 256U);
        if (w >= U.shown + 8U) { U.shown = w; cv_gfx_rect(16, 160, (int)((w > 208U) ? 208U : w), 12, GREEN); lcd_show(cv_fb); }
    } else if (m->cmd_id == CMD_COMMIT) {
        if (!U.receiving || U.next != U.size) { fail("The file is incomplete."); return; }
        U.receiving = false;
        /* The header goes in last: until now the staging area is not an image. */
        if (flash_write(FL_STAGE, U.header, IMG_HDR) != 0 || image_ok(FL_STAGE, floor_get()) != CV_FI_TRUE) {
            (void)flash_erase_page(FL_STAGE);
            fail("The file is damaged. Nothing was changed.");
            return;
        }
        reply(CMD_COMMIT | 0x8000U, NULL, 0U);
        U.commit = true;
    } else { fail("The device is waiting for an update."); }
}
void usb_received(const uint8_t p[64])
{
    cv_wire_msg_t m;
    cv_wire_err_t rc = cv_wire_reasm_feed(&U.rx, p, CV_WIRE_PKT_SIZE, sys_ms64(), &m);
    if (rc == CV_WIRE_OK) { message(&m); }
    else if (rc != CV_WIRE_MORE) { fail("Bad packet"); }
}
static void accept(void)
{
    U.confirm = false;
    screen("Update", AMBER, "Receiving. The old version stays until the new one is checked.", NULL);
    /* The header and the start of the code share the second page. */
    for (uint32_t a = FL_STAGE; a < FL_STAGE + IMG_HDR; a += FL_PAGE) { if (flash_erase_page(a) != 0) { fail("Flash error"); return; } }
    U.size = ((const cv_image_header_t *)U.header)->size;
    U.next = 0U; U.shown = 0U; U.receiving = true; U.last = sys_ms();
    reply(CMD_BEGIN | 0x8000U, NULL, 0U);
}
static void __attribute__((noreturn)) update(const char *why)
{
    screen("Update", AMBER, why, "hold < to restart");
    usb_start();
    while (buttons_read() != 0U && sys_ms() < 10000U) { usb_poll(); }
    unsigned held = 0U;
    uint32_t since = sys_ms();
    U.last = sys_ms();
    for (;;) {
        usb_poll();
        unsigned b = buttons_read();
        if (b != held) { held = b; since = sys_ms(); }
        uint32_t ms = sys_ms() - since;
        if (U.commit) {
            uint32_t t = sys_ms();
            while (usb_busy() && sys_ms() - t < 500U) { usb_poll(); }
            screen("Update", AMBER, "Installing. Keep the power on.", NULL);
            if (install() != 0) { screen("Update failed", RED, "Restart and try again.", NULL); U.commit = false; continue; }
            screen("Update done", GREEN, "Restarting.", NULL);
            sys_delay_ms(1000U);
            sys_restart();
        }
        if (U.confirm && held == CV_BTN_SW2 && ms >= CV_BTN_CONFIRM_HOLD_MS) { accept(); since = sys_ms(); }
        else if (U.confirm && ((held == CV_BTN_SW1 && ms >= 900U) || sys_ms() - U.last > 120000U)) {
            fail("Cancelled on the device."); since = sys_ms();
            while (buttons_read() != 0U) { usb_poll(); }
        } else if (!U.receiving && held == CV_BTN_SW1 && ms >= 1500U) { sys_restart(); }
        else if (U.receiving && sys_ms() - U.last > 30000U) { fail("The computer stopped sending."); }
        __WFI();
    }
}

static void __attribute__((noreturn)) start_app(void)
{
    const uint32_t *v = (const uint32_t *)(FL_APP + IMG_HDR);
    __disable_irq();
    SysTick->CTRL = 0U;
    SCB->ICSR = SCB_ICSR_PENDSTCLR_Msk;
    __asm volatile("msr msplim, %2\n msr msp, %0\n cpsie i\n bx %1\n" : : "r"(v[0]), "r"(v[1]), "r"(0U));
    __builtin_unreachable();
}

__attribute__((noreturn)) int main(void)             /* never returns, so the guard may change inside it */
{
    volatile uint32_t *flag = (volatile uint32_t *)BOOT_FLAG_ADDR;
    bool asked = flag[0] == BOOT_FLAG_A && flag[1] == BOOT_FLAG_B;
    flag[0] = 0U; flag[1] = 0U;
    sys_init();
    board_init();
    /* Times the double checks and guards the stack. Without it both still work, only predictably. */
    uint32_t guard;
    if (rng_init() == 0 && cv_platform_random((uint8_t *)&guard, sizeof(guard)) == 0) { __stack_chk_guard = guard; }
    sys_delay_ms(5U);
    bool key = buttons_read() == CV_BTN_SW3;
    uint32_t floor = floor_get();

    if (!asked && !key) {
        if (image_ok(FL_APP, floor) == CV_FI_TRUE) {
            cv_fi_delay();
            if (image_ok(FL_APP, floor) == CV_FI_TRUE) { start_app(); }
        }
        /* The app is broken but a complete, confirmed update is waiting: finish it. */
        if (image_ok(FL_STAGE, floor) == CV_FI_TRUE) {
            lcd_init();
            screen("Update", AMBER, "Installing. Keep the power on.", NULL);
            if (install() == 0) { sys_restart(); }
        }
    }
    lcd_init();
    update((asked || key) ? "Connect USB and choose Update firmware in the Azael app."
                          : "No valid firmware. Connect USB and choose Update firmware in the Azael app.");
}
