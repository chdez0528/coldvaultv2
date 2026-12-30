#include "cv_board.h"
#include "cv_hal.h"
#include "tusb.h"

/* One vendor-defined HID interface: Windows needs no driver for it. */
static const uint8_t g_report[] = { TUD_HID_REPORT_DESC_GENERIC_INOUT(64) };
enum { CFG_LEN = TUD_CONFIG_DESC_LEN + TUD_HID_INOUT_DESC_LEN };
static const uint8_t g_config[] = {
    TUD_CONFIG_DESCRIPTOR(1, 1, 0, CFG_LEN, 0, 200),
    TUD_HID_INOUT_DESCRIPTOR(0, 0, HID_ITF_PROTOCOL_NONE, sizeof(g_report), 0x01, 0x81, 64, 1)
};
static const tusb_desc_device_t g_device = {
    .bLength = sizeof(tusb_desc_device_t), .bDescriptorType = TUSB_DESC_DEVICE, .bcdUSB = 0x0200,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE, .idVendor = CV_USB_VID, .idProduct = CV_USB_PID,
    .bcdDevice = 0x0100, .iManufacturer = 1, .iProduct = 2, .iSerialNumber = 0, .bNumConfigurations = 1
};
#define TXN 48U
static uint8_t g_tx[TXN][64];
static unsigned g_head, g_count;
static bool g_on;

const uint8_t *tud_descriptor_device_cb(void) { return (const uint8_t *)&g_device; }
const uint8_t *tud_descriptor_configuration_cb(uint8_t i) { (void)i; return g_config; }
const uint8_t *tud_hid_descriptor_report_cb(uint8_t i) { (void)i; return g_report; }
const uint16_t *tud_descriptor_string_cb(uint8_t i, uint16_t lang)
{
    static uint16_t d[16];
    const char *s = (i == 1U || i == 2U) ? "ColdVault" : NULL;
    (void)lang;
    if (i == 0U) { d[0] = 0x0304U; d[1] = 0x0409U; return d; }
    if (s == NULL) { return NULL; }
    unsigned n = 0U;
    while (s[n] != '\0') { d[n + 1U] = (uint8_t)s[n]; n++; }
    d[0] = (uint16_t)(0x0300U | (2U * n + 2U));
    return d;
}
uint16_t tud_hid_get_report_cb(uint8_t i, uint8_t id, hid_report_type_t t, uint8_t *b, uint16_t n)
{ (void)i; (void)id; (void)t; (void)b; (void)n; return 0U; }
void tud_hid_set_report_cb(uint8_t i, uint8_t id, hid_report_type_t t, uint8_t const *b, uint16_t n)
{ (void)i; (void)id; (void)t; if (n == 64U) { usb_received(b); } }
uint32_t tusb_time_millis_api(void) { return sys_ms(); }
void OTG_FS_IRQHandler(void) { tud_int_handler(0); }

void usb_start(void)
{
    pin_mode(GPIOA, 11U, PIN_AF, 10U, false, 0U);
    pin_mode(GPIOA, 12U, PIN_AF, 10U, false, 0U);
    RCC->AHB3ENR |= RCC_AHB3ENR_PWREN;
    PWR->SVMCR |= PWR_SVMCR_USV;                        /* USB supply is valid */
    RCC->CCIPR1 &= ~RCC_CCIPR1_ICLKSEL;                 /* HSI48, trimmed to the host's clock */
    RCC->APB1ENR1 |= RCC_APB1ENR1_CRSEN; (void)RCC->APB1ENR1;
    CRS->CR |= CRS_CR_AUTOTRIMEN | CRS_CR_CEN;
    RCC->AHB2ENR1 |= RCC_AHB2ENR1_OTGEN; (void)RCC->AHB2ENR1;
    const tusb_rhport_init_t in = { .role = TUSB_ROLE_DEVICE, .speed = TUSB_SPEED_FULL };
    g_on = tusb_init(0, &in);
}
static void pump(void)
{
    if (g_count > 0U && tud_hid_ready() && tud_hid_report(0, g_tx[g_head], 64)) {
        g_head = (g_head + 1U) % TXN; g_count--;
    }
}
void usb_poll(void)
{
    if (!g_on) { return; }
    tud_task();
    if (!tud_mounted()) { g_count = 0U; }
    pump();
}
void usb_send(const uint8_t p[64])
{
    if (g_count == TXN) { return; }                     /* the host times out and asks again */
    memcpy(g_tx[(g_head + g_count) % TXN], p, 64U);
    g_count++;
}
void usb_connect(bool on)
{
    g_count = 0U;
    if (on) { (void)tud_connect(); } else { (void)tud_disconnect(); }
}
bool usb_busy(void) { return g_count > 0U || (g_on && tud_mounted() && !tud_hid_ready()); }
bool usb_active(void) { return g_on && tud_mounted() && !tud_suspended(); }
