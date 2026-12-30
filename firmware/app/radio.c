/*
 * The Bluetooth chip: power, its serial line, and loading its program. It comes
 * from the factory empty. This chip writes the program into it and replaces it
 * whenever the build number differs, so one firmware file updates both.
 */
#include "cv_app.h"
#include "cv_hal.h"
#include "cv_radio.h"
#include "../radio/slip.h"

#define RING 2048U
static uint8_t g_rx[RING], g_tx[RING];
static volatile unsigned rx_in, rx_out, tx_in, tx_out;
static slip_t g_slip;
static bool g_on, g_known, g_wanted;
static uint32_t g_since;
static unsigned g_tries;

void USART2_IRQHandler(void)
{
    uint32_t s = USART2->ISR;
    if ((s & USART_ISR_RXNE_RXFNE) != 0U) {
        uint8_t c = (uint8_t)USART2->RDR;
        unsigned n = (rx_in + 1U) % RING;
        if (n != rx_out) { g_rx[rx_in] = c; rx_in = n; }
    }
    if ((s & (USART_ISR_ORE | USART_ISR_FE | USART_ISR_NE)) != 0U) { USART2->ICR = USART_ICR_ORECF | USART_ICR_FECF | USART_ICR_NECF; }
    if ((USART2->CR1 & USART_CR1_TXEIE_TXFNFIE) != 0U && (s & USART_ISR_TXE_TXFNF) != 0U) {
        if (tx_out != tx_in) { USART2->TDR = g_tx[tx_out]; tx_out = (tx_out + 1U) % RING; }
        else { USART2->CR1 &= ~USART_CR1_TXEIE_TXFNFIE; }
    }
}
static void line(uint8_t type, const uint8_t *d, size_t n)
{
    uint8_t w[SLIP_WIRE];
    size_t len = slip_pack(type, d, n, w);
    uint32_t t = sys_ms();
    for (size_t i = 0U; i < len; i++) {
        unsigned next = (tx_in + 1U) % RING;
        while (next == tx_out) { if (sys_ms() - t > 200U) { return; } }     /* the CRC drops the torn frame */
        g_tx[tx_in] = w[i];
        tx_in = next;
        USART2->CR1 |= USART_CR1_TXEIE_TXFNFIE;
    }
}
static void uart(bool on)
{
    NVIC_DisableIRQ(USART2_IRQn);
    RCC->APB1ENR1 |= RCC_APB1ENR1_USART2EN; (void)RCC->APB1ENR1;
    USART2->CR1 = 0U;
    rx_in = rx_out = tx_in = tx_out = 0U;
    memset(&g_slip, 0, sizeof(g_slip));
    if (!on) {
        /* Analog: nothing may feed the unpowered chip through its pins. */
        pin_mode(GPIOA, 2U, PIN_ANALOG, 0U, false, 0U); pin_mode(GPIOA, 3U, PIN_ANALOG, 0U, false, 0U);
        RCC->APB1ENR1 &= ~RCC_APB1ENR1_USART2EN;
        return;
    }
    pin_mode(GPIOA, 2U, PIN_AF, 7U, false, 0U);
    pin_mode(GPIOA, 3U, PIN_AF, 7U, false, 1U);
    USART2->BRR = (SystemCoreClock + (LINK_BAUD / 2U)) / LINK_BAUD;
    USART2->CR1 = USART_CR1_UE | USART_CR1_TE | USART_CR1_RE | USART_CR1_RXNEIE_RXFNEIE;
    NVIC_SetPriority(USART2_IRQn, 1U);
    NVIC_EnableIRQ(USART2_IRQn);
}
static void supply(bool on)
{
    pin_write(GPIOA, 1U, on);
    if (on) { sys_delay_ms(5U); pin_mode(GPIOA, 8U, PIN_IN, 0U, false, 0U); }   /* its reset has a pull-up inside */
    else { pin_write(GPIOA, 8U, false); pin_mode(GPIOA, 8U, PIN_OUT, 0U, false, 0U); }
}

/* ------------------------------------------------------- serial wire debug */
#define SWDIO 0U                        /* PH0 */
#define SWCLK 1U                        /* PH1 */
static void clk(void) { pin_write(GPIOH, SWCLK, false); __NOP(); __NOP(); __NOP(); __NOP(); __NOP(); __NOP(); __NOP(); __NOP(); pin_write(GPIOH, SWCLK, true); __NOP(); __NOP(); __NOP(); __NOP(); }
static void put_bits(uint32_t v, unsigned n) { for (; n > 0U; n--, v >>= 1) { pin_write(GPIOH, SWDIO, (v & 1U) != 0U); clk(); } }
static uint32_t get_bits(unsigned n)
{
    uint32_t v = 0U;
    for (unsigned i = 0U; i < n; i++) {
        pin_write(GPIOH, SWCLK, false);
        for (unsigned k = 0U; k < 12U; k++) { __NOP(); }                         /* 1 k in series: let the line settle */
        if (pin_read(GPIOH, SWDIO)) { v |= 1UL << i; }
        pin_write(GPIOH, SWCLK, true); __NOP(); __NOP(); __NOP(); __NOP();
    }
    return v;
}
static void drive(bool on) { pin_mode(GPIOH, SWDIO, on ? PIN_OUT : PIN_IN, 0U, false, 1U); }
static uint32_t parity(uint32_t v) { return (uint32_t)__builtin_parity(v); }
/* 0 on success. addr is the register's A[3:2] as a byte address. */
static int transfer(bool ap, bool read, uint32_t addr, uint32_t *v)
{
    for (unsigned t = 0U; t < 2000U; t++) {
        uint32_t q = (ap ? 1U : 0U) | (read ? 2U : 0U) | (addr & 0xCU);          /* APnDP, RnW, A2, A3 */
        put_bits(1U | (q << 1) | (parity(q) << 5) | (1U << 7), 8U);
        drive(false);
        (void)get_bits(1U);
        uint32_t ack = get_bits(3U);
        if (ack == 1U && read) {
            uint32_t d = get_bits(32U), p = get_bits(1U);
            (void)get_bits(1U); drive(true);
            put_bits(0U, 8U);
            *v = d;
            return (p == parity(d)) ? 0 : -1;
        }
        (void)get_bits(1U); drive(true);
        if (ack == 1U) { put_bits(*v, 32U); put_bits(parity(*v), 1U); put_bits(0U, 8U); return 0; }
        if (ack != 2U) { return -1; }                                            /* 2 is WAIT: flash is busy */
    }
    return -1;
}
static int dp_w(uint32_t a, uint32_t v) { return transfer(false, false, a, &v); }
static int dp_r(uint32_t a, uint32_t *v) { return transfer(false, true, a, v); }
static int ap_w(uint32_t a, uint32_t v) { return transfer(true, false, a, &v); }
static int ap_r(uint32_t a, uint32_t *v) { return (transfer(true, true, a, v) != 0) ? -1 : dp_r(0xCU, v); }     /* reads answer one step later */
static int mem_w(uint32_t a, uint32_t v) { return (ap_w(0x4U, a) != 0) ? -1 : ap_w(0xCU, v); }
static int mem_r(uint32_t a, uint32_t *v) { return (ap_w(0x4U, a) != 0) ? -1 : ap_r(0xCU, v); }
static int connect(void)
{
    uint32_t v = 0U;
    drive(true); pin_write(GPIOH, SWCLK, true); pin_mode(GPIOH, SWCLK, PIN_OUT, 0U, false, 0U);
    put_bits(0xFFFFFFFFU, 32U); put_bits(0xFFFFFFFFU, 28U); put_bits(0xE79EU, 16U);
    put_bits(0xFFFFFFFFU, 32U); put_bits(0xFFFFFFFFU, 28U); put_bits(0U, 8U);
    if (dp_r(0x0U, &v) != 0 || v != 0x2BA01477U || dp_w(0x0U, 0x1EU) != 0 || dp_w(0x8U, 0U) != 0 || dp_w(0x4U, 0x50000000U) != 0) { return -1; }
    for (unsigned i = 0U; i < 100U; i++) { if (dp_r(0x4U, &v) == 0 && (v & 0xA0000000U) == 0xA0000000U) { return 0; } sys_delay_ms(1U); }
    return -1;
}
#define NVMC 0x4001E000U
static int nvmc_wait(void)
{
    uint32_t v = 0U, t = sys_ms();
    do { if (mem_r(NVMC + 0x400U, &v) == 0 && (v & 1U) != 0U) { return 0; } } while (sys_ms() - t < 1000U);
    return -1;
}
static int program(void)
{
    uint32_t v = 0U;
    if (connect() != 0) { return 1; }                                            /* no answer at all: probably no power */
    /* Nordic's control port: locked chips open only by erasing everything. */
    if (dp_w(0x8U, 0x01000000U) != 0 || ap_r(0xCU, &v) != 0) { return -1; }
    if ((v & 1U) == 0U) {
        if (ap_w(0x4U, 1U) != 0) { return -1; }
        uint32_t t = sys_ms();
        do { sys_delay_ms(5U); if (ap_r(0x8U, &v) != 0) { return -1; } } while (v != 0U && sys_ms() - t < 2000U);
        if (v != 0U || ap_w(0x0U, 1U) != 0 || ap_w(0x0U, 0U) != 0 || ap_w(0x4U, 0U) != 0) { return -1; }
        sys_delay_ms(5U);
        if (connect() != 0) { return -1; }
    }
    /* Memory port, 32-bit, address steps by itself. Then halt the core. */
    if (dp_w(0x8U, 0U) != 0 || ap_w(0x0U, 0x23000052U) != 0 || mem_w(0xE000EDF0U, 0xA05F0003U) != 0) { return -1; }
    if (nvmc_wait() != 0 || mem_w(NVMC + 0x504U, 2U) != 0 || mem_w(NVMC + 0x50CU, 1U) != 0 || nvmc_wait() != 0 || mem_w(NVMC + 0x504U, 1U) != 0) { return -1; }
    for (uint32_t i = 0U; i < cv_radio_words; i++) {
        if ((i % 256U) == 0U && ap_w(0x4U, i * 4U) != 0) { return -1; }          /* the step wraps every 1 KB */
        if (ap_w(0xCU, cv_radio_image[i]) != 0) { return -1; }
    }
    if (nvmc_wait() != 0 || mem_w(NVMC + 0x504U, 0U) != 0) { return -1; }
    for (uint32_t i = 0U; i < cv_radio_words; i++) {
        if ((i % 256U) == 0U && (ap_w(0x4U, i * 4U) != 0 || transfer(true, true, 0xCU, &v) != 0)) { return -1; }
        bool last = (i % 256U) == 255U || i + 1U == cv_radio_words;
        if ((last ? dp_r(0xCU, &v) : transfer(true, true, 0xCU, &v)) != 0 || v != cv_radio_image[i]) { return -1; }
    }
    return 0;
}
int radio_program(void)
{
    uart(false);
    supply(false); sys_delay_ms(50U); supply(true); sys_delay_ms(20U);
    int rc = program();
    pin_mode(GPIOH, SWDIO, PIN_ANALOG, 0U, false, 0U); pin_mode(GPIOH, SWCLK, PIN_ANALOG, 0U, false, 0U);
    supply(false); sys_delay_ms(50U);                  /* a full restart, out of debug mode */
    return rc;
}

/* ------------------------------------------------------------------ states */
static void start(void) { supply(true); uart(true); g_known = false; g_since = sys_ms(); }
void radio_power(bool on)
{
    g_on = g_wanted = on;
    g_tries = 0U;
    if (on) { start(); } else { uart(false); supply(false); }
}
void radio_send(const uint8_t p[64]) { if (g_on && g_known) { line(L_DATA, p, 64U); } }
void radio_drop(void) { if (g_on && g_known) { line(L_DROP, NULL, 0U); } }
static void visible(uint8_t s) { cv_app_radio_event((s == 2U) ? CV_RADIO_CONNECTED : CV_RADIO_VISIBLE); }
static void frame(const uint8_t *b, size_t n)
{
    if (b[0] == L_READY && n == 10U) {
        if (memcmp(b + 1, (const uint8_t *)cv_radio_image + 0x200U, 8U) != 0) { return; }   /* old program: the timeout loads the new one */
        g_known = true;
        line(L_ON, NULL, 0U);
        if (b[9] == 0U) { return; }
        visible(b[9]);
    } else if (b[0] == L_STATE && n == 2U && g_known) { if (b[1] != 0U) { visible(b[1]); } }
    else if (b[0] == L_DATA && n == 65U && g_known) { cv_app_radio_rx(b + 1); }
}
static bool g_load;                                    /* one round later, so that the screen can say so first */
void radio_poll(void)
{
    if (!g_on) { return; }
    while (g_on && rx_out != rx_in) {
        uint8_t c = g_rx[rx_out];
        rx_out = (rx_out + 1U) % RING;
        size_t n = slip_feed(&g_slip, c);
        if (n > 0U) { frame(g_slip.b, n); }
    }
    if (!g_on || g_known) { return; }
    if (g_load) {
        g_load = false;
        int rc = radio_program();
        if (rc == 0) { start(); } else { g_on = false; supply(false); cv_app_radio_event((rc > 0) ? CV_RADIO_NO_POWER : CV_RADIO_FAILED); }
        return;
    }
    if (sys_ms() - g_since > 1500U) {
        if (g_tries++ < 2U) { g_load = true; cv_app_radio_event(CV_RADIO_LOADING); }
        else { g_on = false; uart(false); supply(false); cv_app_radio_event(CV_RADIO_FAILED); }
    }
}
