#include "cv_hal.h"

static volatile uint32_t g_ms;
uint32_t SystemCoreClock = 16000000U;

void SysTick_Handler(void) { g_ms++; }
uint32_t sys_ms(void) { return g_ms; }
void sys_delay_ms(uint32_t ms) { uint32_t t = g_ms; while ((g_ms - t) <= ms) { __WFI(); } }

void sys_delay_us(uint32_t us)
{
    uint32_t t = DWT->CYCCNT, n = us * 16U;
    while ((DWT->CYCCNT - t) < n) { }
}

/* HSI16 as system clock: within the default voltage range with 2 wait states. */
void sys_init(void)
{
    FLASH->ACR = (FLASH->ACR & ~FLASH_ACR_LATENCY) | 2U;
    while ((FLASH->ACR & FLASH_ACR_LATENCY) != 2U) { }
    RCC->CR |= RCC_CR_HSION;
    while ((RCC->CR & RCC_CR_HSIRDY) == 0U) { }
    RCC->CFGR1 = (RCC->CFGR1 & ~RCC_CFGR1_SW) | RCC_CFGR1_SW_0;
    while ((RCC->CFGR1 & RCC_CFGR1_SWS) != RCC_CFGR1_SWS_0) { }
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    DWT->CYCCNT = 0U;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
    (void)SysTick_Config(16000U);
    RCC->AHB2ENR1 |= RCC_AHB2ENR1_GPIOAEN | RCC_AHB2ENR1_GPIOBEN |
                     RCC_AHB2ENR1_GPIOCEN | RCC_AHB2ENR1_GPIOHEN;
    (void)RCC->AHB2ENR1;
}

void pin_mode(GPIO_TypeDef *p, unsigned n, unsigned mode, unsigned af, bool od, unsigned pull)
{
    p->AFR[n / 8U] = (p->AFR[n / 8U] & ~(15UL << (4U * (n % 8U)))) | ((uint32_t)af << (4U * (n % 8U)));
    p->OTYPER = (p->OTYPER & ~(1UL << n)) | ((od ? 1UL : 0UL) << n);
    p->OSPEEDR = (p->OSPEEDR & ~(3UL << (2U * n))) | (1UL << (2U * n));
    p->PUPDR = (p->PUPDR & ~(3UL << (2U * n))) | ((uint32_t)pull << (2U * n));
    p->MODER = (p->MODER & ~(3UL << (2U * n))) | ((uint32_t)mode << (2U * n));
}
void pin_write(GPIO_TypeDef *p, unsigned n, bool v) { p->BSRR = v ? (1UL << n) : (1UL << (n + 16U)); }
bool pin_read(GPIO_TypeDef *p, unsigned n) { return ((p->IDR >> n) & 1U) != 0U; }

void board_init(void)
{
    /* Radio rail off. Its signal pins stay analog so they cannot back-power it. */
    pin_write(GPIOA, 1U, false);
    pin_mode(GPIOA, 1U, PIN_OUT, 0U, false, 0U);
    pin_write(GPIOB, 0U, false);                       /* backlight off */
    pin_mode(GPIOB, 0U, PIN_OUT, 0U, false, 0U);
    pin_write(GPIOB, 15U, true);                       /* SE050 ENA */
    pin_mode(GPIOB, 15U, PIN_OUT, 0U, false, 0U);
    pin_mode(GPIOH, 3U, PIN_IN, 0U, false, 0U);
    pin_mode(GPIOB, 4U, PIN_IN, 0U, false, 0U);
    pin_mode(GPIOB, 5U, PIN_IN, 0U, false, 0U);
    pin_mode(GPIOA, 9U, PIN_IN, 0U, false, 0U);
}

unsigned buttons_read(void)
{
    return (pin_read(GPIOH, 3U) ? CV_BTN_SW1 : 0U) |   /* active high */
           (pin_read(GPIOB, 4U) ? 0U : CV_BTN_SW2) |
           (pin_read(GPIOB, 5U) ? 0U : CV_BTN_SW3);
}
bool usb_power_present(void) { return pin_read(GPIOA, 9U); }

unsigned rdp_level(void)
{
    uint32_t r = (FLASH->OPTR & FLASH_OPTR_RDP) >> FLASH_OPTR_RDP_Pos;
    return (r == 0xAAU) ? 0U : ((r == 0xCCU) ? 2U : 1U);
}

/* Freestanding runtime. */
void *memcpy(void *d, const void *s, size_t n)
{ unsigned char *a = d; const unsigned char *b = s; while (n--) { *a++ = *b++; } return d; }
void *memset(void *d, int c, size_t n)
{ unsigned char *a = d; while (n--) { *a++ = (unsigned char)c; } return d; }
void __aeabi_memcpy(void *d, const void *s, size_t n) { (void)memcpy(d, s, n); }
void __aeabi_memcpy4(void *d, const void *s, size_t n) { (void)memcpy(d, s, n); }
void __aeabi_memset(void *d, size_t n, int c) { (void)memset(d, c, n); }
void __aeabi_memclr(void *d, size_t n) { (void)memset(d, 0, n); }
void __aeabi_memclr4(void *d, size_t n) { (void)memset(d, 0, n); }
