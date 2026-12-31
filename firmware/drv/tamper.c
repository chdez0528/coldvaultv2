/*
 * The chip's own alarm. When it goes off, the hardware erases the registers that
 * hold the key of the unlocked session, and SRAM2 with the secrets and the stack.
 * The interrupt then wipes the rest and restarts (startup.c). The stored wallet is
 * never touched: the device is only locked.
 *
 * The bootloader clears the alarm before anything else runs and leaves what it saw
 * in TAMP_SEEN_ADDR. Without that note (an older bootloader) nothing would clear
 * the alarm, so it is not switched on.
 */
#include "cv_hal.h"
#include "cv_layout.h"
#include "cv_entropy_bip39.h"

#ifdef CV_RELEASE
#define DEBUG_PORT TAMP_CR1_ITAMP6E
#else
#define DEBUG_PORT 0U
#endif
#define SOURCES (TAMP_CR1_ITAMP1E | TAMP_CR1_ITAMP2E | TAMP_CR1_ITAMP9E | DEBUG_PORT)

static bool g_armed, g_in_chip;
static uint8_t g_key[32] __attribute__((section(".secret")));   /* only if the registers do not hold it */

static bool seen(uint32_t *flags)
{
    const volatile uint32_t *w = (const volatile uint32_t *)TAMP_SEEN_ADDR;
    *flags = w[0];
    return w[1] == (w[0] ^ TAMP_SEEN_MARK);
}
static void access(void)
{
    RCC->AHB3ENR |= RCC_AHB3ENR_PWREN; (void)RCC->AHB3ENR;
    RCC->APB3ENR |= RCC_APB3ENR_RTCAPBEN; (void)RCC->APB3ENR;
    PWR->DBPR |= PWR_DBPR_DBP; (void)PWR->DBPR;
}
const char *tamper_reason(void)
{
    uint32_t f = 0U;
    bool brownout = (RCC->CSR & RCC_CSR_BORRSTF) != 0U;
    RCC->CSR |= RCC_CSR_RMVF;
    if (!seen(&f)) { return NULL; }
    if (brownout) { f &= ~TAMP_CR1_ITAMP1E; }                    /* a flat battery, not an attack */
    f &= SOURCES;
    if (f == 0U) { return NULL; }
    if ((f & TAMP_CR1_ITAMP1E) != 0U) { return "Locked by an alarm: abnormal supply voltage. If this repeats, stop using it."; }
    if ((f & TAMP_CR1_ITAMP2E) != 0U) { return "Locked by an alarm: too hot or too cold. If this repeats, stop using it."; }
    if ((f & TAMP_CR1_ITAMP9E) != 0U) { return "Locked by an alarm: a fault in the main chip. If this repeats, stop using it."; }
    return "Locked by an alarm: someone used the debug port. Do not use this device.";
}
void tamper_arm(void)
{
    uint32_t f;
#ifdef CV_ALARM_OFF
    return;                                                    /* first start of a new board design, see docs/MANUFACTURING.md */
#endif
    if (g_armed || !seen(&f)) { return; }
    access();
    PWR->BDCR1 |= PWR_BDCR1_MONEN;                              /* voltage and temperature monitors */
    sys_delay_ms(1U);
    TAMP->SCR = 0xFFFFFFFFU;
    TAMP->CR1 = SOURCES;
    TAMP->IER = SOURCES;
    __DSB();
    NVIC_SetPriority(TAMP_IRQn, 0U);
    NVIC_EnableIRQ(TAMP_IRQn);
    g_armed = true;
}

int session_key_put(const uint8_t key[32])
{
    uint32_t w[8], bad = 0U;
    tamper_arm();
    access();
    if (g_armed && (TAMP->SR & SOURCES) != 0U) { return -1; }
    memcpy(w, key, sizeof(w));
    for (unsigned i = 0U; i < 8U; i++) { (&TAMP->BKP0R)[i] = w[i]; }
    __DSB();
    for (unsigned i = 0U; i < 8U; i++) { bad |= (&TAMP->BKP0R)[i] ^ w[i]; }
    cv_secure_zeroize(w, sizeof(w));
    g_in_chip = bad == 0U;
    if (!g_in_chip) { memcpy(g_key, key, sizeof(g_key)); }
    return 0;
}
int session_key_get(uint8_t key[32])
{
    uint32_t w[8];
    if (g_in_chip) {
        for (unsigned i = 0U; i < 8U; i++) { w[i] = (&TAMP->BKP0R)[i]; }
        memcpy(key, w, sizeof(w));
        cv_secure_zeroize(w, sizeof(w));
    } else { memcpy(key, g_key, sizeof(g_key)); }
    return 0;
}
void session_key_drop(void)
{
    access();
    for (unsigned i = 0U; i < 8U; i++) { (&TAMP->BKP0R)[i] = 0U; }
    cv_secure_zeroize(g_key, sizeof(g_key));
    g_in_chip = false;
}
