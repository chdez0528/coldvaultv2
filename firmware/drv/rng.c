#include "cv_hal.h"
static bool g_ok;

int rng_init(void)
{
    g_ok = false;
    RCC->CR |= RCC_CR_HSI48ON;
    uint32_t t = sys_ms();
    while ((RCC->CR & RCC_CR_HSI48RDY) == 0U) { if (sys_ms() - t > 10U) { return -1; } }
    RCC->CCIPR2 &= ~RCC_CCIPR2_RNGSEL;                 /* HSI48 */
    RCC->AHB2ENR1 |= RCC_AHB2ENR1_RNGEN;
    (void)RCC->AHB2ENR1;
    /* ST's NIST SP800-90B configuration, from the CMSIS device header. */
    RNG->CR = RNG_CR_NIST_VALUE | RNG_CR_CONDRST;
    RNG->HTCR = RNG_HTCR_NIST_VALUE;
    RNG->NSCR = RNG_NSCR_NIST_VALUE;
    RNG->CR = RNG_CR_NIST_VALUE;
    t = sys_ms();
    while ((RNG->CR & RNG_CR_CONDRST) != 0U) { if (sys_ms() - t > 10U) { return -1; } }
    RNG->CR |= RNG_CR_RNGEN;
    g_ok = true;
    uint8_t probe[16];
    if (cv_platform_random(probe, sizeof(probe)) != 0) { g_ok = false; }
    return g_ok ? 0 : -1;
}

int cv_platform_random(uint8_t *out, size_t len)
{
    if (!g_ok || out == NULL) { return -1; }
    for (size_t i = 0U; i < len; ) {
        uint32_t t = sys_ms();
        for (;;) {
            uint32_t sr = RNG->SR;
            if ((sr & (RNG_SR_SEIS | RNG_SR_CEIS | RNG_SR_SECS | RNG_SR_CECS)) != 0U ||
                sys_ms() - t > 100U) {
                g_ok = false;
                memset(out, 0, len);
                return -1;
            }
            if ((sr & RNG_SR_DRDY) != 0U) { break; }
        }
        uint32_t w = RNG->DR;
        if (w == 0U) { continue; }                     /* RM: discard zero reads */
        for (unsigned b = 0U; b < 4U && i < len; b++) { out[i++] = (uint8_t)(w >> (8U * b)); }
    }
    return 0;
}
