/*
 * The Bluetooth chip (nRF52840). It carries 64-byte packets between the air and
 * the main chip and nothing else. It holds no keys and cannot read what passes:
 * the main chip and the app encrypt end to end. Treat this chip as hostile.
 */
#include <string.h>
#include "FreeRTOS.h"
#include "task.h"
#include "nrf.h"
#include "slip.h"
#include "nimble/nimble/host/include/host/ble_hs.h"
#include "nimble/nimble/host/services/gap/include/services/gap/ble_svc_gap.h"
#include "nimble/nimble/host/services/gatt/include/services/gatt/ble_svc_gatt.h"
#include "nimble/porting/nimble/include/nimble/nimble_port.h"
#include "nimble/porting/npl/freertos/include/nimble/nimble_port_freertos.h"

/* Filled in by the build with the hash of this image, so the main chip knows what is loaded. */
__attribute__((used, section(".build_id"))) const volatile uint8_t build_id[8] = { 0 };

#define RX_PIN 8U                       /* from PA2 */
#define TX_PIN 6U                       /* to PA3 */
#define RING   1024U

static uint8_t g_rx[RING], g_tx[2048];
static volatile unsigned rx_in, rx_out, tx_in, tx_out;
static volatile bool tx_busy;
static TaskHandle_t g_task;
static uint8_t g_own_type;
static uint16_t g_conn = BLE_HS_CONN_HANDLE_NONE, g_notify;
static bool g_synced, g_want, g_subscribed;
static uint8_t g_state;

/* 7f1c0001-9a35-4c0e-8d0c-c01dc01dc01d and ...0002, ...0003 */
#define UUID(n) BLE_UUID128_INIT(0x1D, 0xC0, 0x1D, 0xC0, 0x1D, 0xC0, 0x0C, 0x8D, 0x0E, 0x4C, 0x35, 0x9A, (n), 0x00, 0x1C, 0x7F)
static const ble_uuid128_t SERVICE = UUID(1), WRITE = UUID(2), NOTIFY = UUID(3);

/* ------------------------------------------------------------ serial line */
void UARTE0_UART0_IRQHandler(void)
{
    if (NRF_UART0->EVENTS_RXDRDY != 0U) {
        NRF_UART0->EVENTS_RXDRDY = 0U;
        uint8_t c = (uint8_t)NRF_UART0->RXD;
        unsigned next = (rx_in + 1U) % RING;
        if (next != rx_out) { g_rx[rx_in] = c; rx_in = next; }
        BaseType_t woken = pdFALSE;
        if (g_task != NULL && (c == 0xC0U)) { vTaskNotifyGiveFromISR(g_task, &woken); }
        portYIELD_FROM_ISR(woken);
    }
    if (NRF_UART0->EVENTS_ERROR != 0U) { NRF_UART0->EVENTS_ERROR = 0U; NRF_UART0->ERRORSRC = NRF_UART0->ERRORSRC; }
    if (NRF_UART0->EVENTS_TXDRDY != 0U) {
        NRF_UART0->EVENTS_TXDRDY = 0U;
        if (tx_out != tx_in) { NRF_UART0->TXD = g_tx[tx_out]; tx_out = (tx_out + 1U) % sizeof(g_tx); }
        else { tx_busy = false; }
    }
}
static void uart_init(void)
{
    NRF_P0->PIN_CNF[RX_PIN] = (GPIO_PIN_CNF_PULL_Pullup << GPIO_PIN_CNF_PULL_Pos);
    NRF_P0->OUTSET = 1UL << TX_PIN;
    NRF_P0->PIN_CNF[TX_PIN] = GPIO_PIN_CNF_DIR_Output | (GPIO_PIN_CNF_INPUT_Disconnect << GPIO_PIN_CNF_INPUT_Pos);
    NRF_UART0->PSEL.RXD = RX_PIN; NRF_UART0->PSEL.TXD = TX_PIN;
    NRF_UART0->PSEL.CTS = NRF_UART0->PSEL.RTS = 0xFFFFFFFFUL;
    NRF_UART0->BAUDRATE = UART_BAUDRATE_BAUDRATE_Baud230400;
    NRF_UART0->CONFIG = 0U;
    NRF_UART0->ENABLE = UART_ENABLE_ENABLE_Enabled;
    NRF_UART0->INTENSET = UART_INTENSET_RXDRDY_Msk | UART_INTENSET_TXDRDY_Msk | UART_INTENSET_ERROR_Msk;
    NVIC_SetPriority(UARTE0_UART0_IRQn, 6U);
    NVIC_EnableIRQ(UARTE0_UART0_IRQn);
    NRF_UART0->TASKS_STARTRX = 1U; NRF_UART0->TASKS_STARTTX = 1U;
}
static void line_send(uint8_t type, const uint8_t *d, size_t n)
{
    uint8_t w[SLIP_WIRE];
    size_t len = slip_pack(type, d, n, w);
    taskENTER_CRITICAL();
    unsigned room = (tx_out + sizeof(g_tx) - tx_in - 1U) % sizeof(g_tx);
    if (len <= room) {
        for (size_t i = 0U; i < len; i++) { g_tx[tx_in] = w[i]; tx_in = (tx_in + 1U) % sizeof(g_tx); }
        if (!tx_busy) { tx_busy = true; NRF_UART0->TXD = g_tx[tx_out]; tx_out = (tx_out + 1U) % sizeof(g_tx); }
    }
    taskEXIT_CRITICAL();
}
static void state(uint8_t s) { g_state = s; line_send(L_STATE, &s, 1U); }
static void ready(void)
{
    uint8_t d[9];
    for (unsigned i = 0U; i < 8U; i++) { d[i] = build_id[i]; }
    d[8] = g_state;
    line_send(L_READY, d, 9U);
}

/* --------------------------------------------------------------- Bluetooth */
static int on_access(uint16_t conn, uint16_t attr, struct ble_gatt_access_ctxt *c, void *arg)
{
    uint8_t p[64];
    uint16_t n = 0U;
    (void)conn; (void)attr; (void)arg;
    if (c->op != BLE_GATT_ACCESS_OP_WRITE_CHR) { return BLE_ATT_ERR_UNLIKELY; }
    if (OS_MBUF_PKTLEN(c->om) != sizeof(p) || ble_hs_mbuf_to_flat(c->om, p, sizeof(p), &n) != 0) { return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN; }
    line_send(L_DATA, p, n);
    return 0;
}
static const struct ble_gatt_svc_def SERVICES[] = {
    { .type = BLE_GATT_SVC_TYPE_PRIMARY, .uuid = &SERVICE.u,
      .characteristics = (struct ble_gatt_chr_def[]) {
          { .uuid = &WRITE.u, .access_cb = on_access, .flags = BLE_GATT_CHR_F_WRITE },
          { .uuid = &NOTIFY.u, .access_cb = on_access, .flags = BLE_GATT_CHR_F_NOTIFY, .val_handle = &g_notify },
          { 0 } } },
    { 0 }
};
static void advertise(void);
static int on_gap(struct ble_gap_event *e, void *arg)
{
    (void)arg;
    switch (e->type) {
        case BLE_GAP_EVENT_CONNECT:
            if (e->connect.status == 0) { g_conn = e->connect.conn_handle; g_subscribed = false; } else { advertise(); }
            break;
        case BLE_GAP_EVENT_SUBSCRIBE:
            if (e->subscribe.attr_handle == g_notify) { g_subscribed = e->subscribe.cur_notify != 0U; state(g_subscribed ? 2U : 1U); }
            break;
        case BLE_GAP_EVENT_DISCONNECT:
            g_conn = BLE_HS_CONN_HANDLE_NONE; g_subscribed = false;
            if (g_want) { advertise(); } else { state(0U); }
            break;
        case BLE_GAP_EVENT_ADV_COMPLETE: advertise(); break;
        default: break;
    }
    return 0;
}
static void advertise(void)
{
    struct ble_hs_adv_fields f, r;
    struct ble_gap_adv_params p;
    ble_addr_t a;
    if (!g_synced || !g_want || g_conn != BLE_HS_CONN_HANDLE_NONE || ble_gap_adv_active()) { return; }
    /* A new random address each time, so that nobody can follow the owner around. */
    if (ble_hs_id_gen_rnd(1, &a) != 0 || ble_hs_id_set_rnd(a.val) != 0) { return; }
    g_own_type = BLE_OWN_ADDR_RANDOM;
    memset(&f, 0, sizeof(f)); memset(&r, 0, sizeof(r)); memset(&p, 0, sizeof(p));
    f.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    f.uuids128 = &SERVICE; f.num_uuids128 = 1; f.uuids128_is_complete = 1;
    r.name = (const uint8_t *)"ColdVault"; r.name_len = 9U; r.name_is_complete = 1;
    p.conn_mode = BLE_GAP_CONN_MODE_UND; p.disc_mode = BLE_GAP_DISC_MODE_GEN;
    p.itvl_min = BLE_GAP_ADV_ITVL_MS(200); p.itvl_max = BLE_GAP_ADV_ITVL_MS(250);
    if (ble_gap_adv_set_fields(&f) == 0 && ble_gap_adv_rsp_set_fields(&r) == 0 &&
        ble_gap_adv_start(g_own_type, NULL, BLE_HS_FOREVER, &p, on_gap, NULL) == 0) { state(1U); }
}
static void on_sync(void) { g_synced = true; ready(); advertise(); }
static void on_reset(int why) { (void)why; g_synced = false; g_conn = BLE_HS_CONN_HANDLE_NONE; }

/* ------------------------------------------------------------------ tasks */
static void from_main_chip(const uint8_t *b, size_t n)
{
    switch (b[0]) {
        case L_ON:  g_want = true; advertise(); break;
        case L_OFF:
            g_want = false;
            (void)ble_gap_adv_stop();
            if (g_conn != BLE_HS_CONN_HANDLE_NONE) { (void)ble_gap_terminate(g_conn, BLE_ERR_REM_USER_CONN_TERM); } else { state(0U); }
            break;
        case L_DROP: if (g_conn != BLE_HS_CONN_HANDLE_NONE) { (void)ble_gap_terminate(g_conn, BLE_ERR_REM_USER_CONN_TERM); } break;
        case L_ASK: ready(); break;
        case L_DATA:
            if (n == 65U && g_conn != BLE_HS_CONN_HANDLE_NONE && g_subscribed) {
                /* The host may be out of buffers for a moment. Wait rather than lose a packet. */
                for (unsigned i = 0U; i < 200U; i++) {
                    struct os_mbuf *m = ble_hs_mbuf_from_flat(b + 1, 64U);
                    if (m != NULL && ble_gatts_notify_custom(g_conn, g_notify, m) == 0) { break; }   /* m is always consumed */
                    vTaskDelay(pdMS_TO_TICKS(5));
                }
            }
            break;
        default: break;
    }
}
static void line_task(void *arg)
{
    static slip_t s;
    (void)arg;
    for (;;) {
        while (rx_out != rx_in) {
            uint8_t c = g_rx[rx_out];
            rx_out = (rx_out + 1U) % RING;
            size_t n = slip_feed(&s, c);
            if (n > 0U) { from_main_chip(s.b, n); }
        }
        (void)ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(200));
    }
}
static void host_task(void *arg) { (void)arg; nimble_port_run(); }
static void start_task(void *arg)
{
    (void)arg;
    uart_init();
    (void)xTaskCreate(line_task, "line", 512, NULL, 3, &g_task);
    nimble_port_init();
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;
    ble_svc_gap_init(); ble_svc_gatt_init();
    (void)ble_svc_gap_device_name_set("ColdVault");
    if (ble_gatts_count_cfg(SERVICES) != 0 || ble_gatts_add_svcs(SERVICES) != 0) { NVIC_SystemReset(); }
    nimble_port_freertos_init(host_task);
    vTaskDelete(NULL);
}
void vApplicationStackOverflowHook(TaskHandle_t t, char *n) { (void)t; (void)n; NVIC_SystemReset(); }
void vApplicationMallocFailedHook(void) { NVIC_SystemReset(); }
void vApplicationIdleHook(void) { }

int main(void)
{
    NRF_POWER->DCDCEN = 0U;             /* the module may lack the inductor: stay on the LDO */
    NRF_CLOCK->TASKS_HFCLKSTART = 1U;
    while (NRF_CLOCK->EVENTS_HFCLKSTARTED == 0U) { }
    /* No 32 kHz crystal on the board for this chip: derive it from the 32 MHz one. */
    NRF_CLOCK->LFCLKSRC = CLOCK_LFCLKSRC_SRC_Synth << CLOCK_LFCLKSRC_SRC_Pos;
    NRF_CLOCK->EVENTS_LFCLKSTARTED = 0U;
    NRF_CLOCK->TASKS_LFCLKSTART = 1U;
    while (NRF_CLOCK->EVENTS_LFCLKSTARTED == 0U) { }
    (void)xTaskCreate(start_task, "init", 1024, NULL, 1, NULL);
    vTaskStartScheduler();
    for (;;) { }
}
