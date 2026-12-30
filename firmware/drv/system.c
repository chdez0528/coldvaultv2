#include "cv_hal.h"

static volatile uint64_t g_ms;
uint32_t SystemCoreClock = 4000000U;

void SysTick_Handler(void) { g_ms++; }
uint32_t sys_ms(void) { return (uint32_t)g_ms; }
uint64_t sys_ms64(void) { uint64_t a, b; do { a = g_ms; b = g_ms; } while (a != b); return a; }
void sys_delay_ms(uint32_t ms) { uint32_t t = sys_ms(); while ((sys_ms() - t) <= ms) { __WFI(); } }
void sys_delay_us(uint32_t us)
{
    uint32_t t = DWT->CYCCNT, n = us * (SystemCoreClock / 1000000U);
    while ((DWT->CYCCNT - t) < n) { }
}
void sys_restart(void) { NVIC_SystemReset(); }

/* Spin with a limit: a clock that never starts must restart the device, not hang it. */
#define UNTIL(c) do { uint32_t n_ = 4000000U; while (!(c)) { if (--n_ == 0U) { sys_restart(); } } } while (0)

/* HSI16 -> PLL1 -> 160 MHz, voltage range 1 with the booster (RM0456). */
void sys_clocks(void)
{
    RCC->CR |= RCC_CR_HSION | RCC_CR_HSI48ON;
    UNTIL((RCC->CR & RCC_CR_HSIRDY) != 0U);
    UNTIL((RCC->CR & RCC_CR_HSI48RDY) != 0U);
    RCC->AHB3ENR |= RCC_AHB3ENR_PWREN; (void)RCC->AHB3ENR;

    FLASH->ACR = (FLASH->ACR & ~FLASH_ACR_LATENCY) | 4U;
    UNTIL((FLASH->ACR & FLASH_ACR_LATENCY) == 4U);

    RCC->CFGR1 = (RCC->CFGR1 & ~RCC_CFGR1_SW) | RCC_CFGR1_SW_0 | RCC_CFGR1_STOPWUCK;
    UNTIL((RCC->CFGR1 & RCC_CFGR1_SWS) == RCC_CFGR1_SWS_0);
    RCC->CR &= ~RCC_CR_PLL1ON;
    UNTIL((RCC->CR & RCC_CR_PLL1RDY) == 0U);
    /* source HSI16, input 8..16 MHz, M = 1, booster divider 1, output R */
    RCC->PLL1CFGR = RCC_PLL1CFGR_PLL1SRC_1 | RCC_PLL1CFGR_PLL1RGE | RCC_PLL1CFGR_PLL1REN;
    RCC->PLL1DIVR = (10U - 1U) | (1U << 9) | (1U << 16);          /* N = 10, R = 1 */
    PWR->VOSR = (PWR->VOSR & ~PWR_VOSR_VOS) | PWR_VOSR_VOS;       /* range 1 */
    UNTIL((PWR->VOSR & PWR_VOSR_VOSRDY) != 0U);
    PWR->VOSR |= PWR_VOSR_BOOSTEN;
    UNTIL((PWR->VOSR & PWR_VOSR_BOOSTRDY) != 0U);
    RCC->CR |= RCC_CR_PLL1ON;
    UNTIL((RCC->CR & RCC_CR_PLL1RDY) != 0U);
    RCC->CFGR1 |= RCC_CFGR1_SW;
    UNTIL((RCC->CFGR1 & RCC_CFGR1_SWS) == RCC_CFGR1_SWS);
    SystemCoreClock = 160000000U;
    SysTick->LOAD = 160000U - 1U; SysTick->VAL = 0U;
}

void sys_init(void)
{
    sys_clocks();
    ICACHE->CR |= ICACHE_CR_EN;
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    DWT->CYCCNT = 0U;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
    (void)SysTick_Config(160000U);
    RCC->AHB2ENR1 |= RCC_AHB2ENR1_GPIOAEN | RCC_AHB2ENR1_GPIOBEN |
                     RCC_AHB2ENR1_GPIOCEN | RCC_AHB2ENR1_GPIOHEN;
    (void)RCC->AHB2ENR1;
}

/* RAM and peripherals never execute; flash is never written by a plain store
 * except through the flash driver, which needs it writable. */
void sys_mpu(void)
{
#define REGION(n, lo, hi, ap, xn, attr) do { MPU->RNR = (n); \
    MPU->RBAR = (lo) | ((ap) << 1) | (xn); MPU->RLAR = ((hi) & ~31U) | ((attr) << 1) | 1U; } while (0)
    __DMB();
    MPU->CTRL = 0U;
    MPU->MAIR0 = 0x000400AAU;           /* 0: write-through memory  1: (unused)  2: device-nGnRE */
    REGION(0U, 0x08000000U, 0x081FFFFFU, 0U, 0U, 0U);   /* code */
    REGION(1U, 0x20000000U, 0x200BFFFFU, 0U, 1U, 0U);   /* RAM, no execute */
    REGION(2U, 0x40000000U, 0x5FFFFFFFU, 0U, 1U, 2U);   /* peripherals */
    REGION(3U, 0x0BF80000U, 0x0BFFFFFFU, 2U, 1U, 2U);   /* chip ID area, read only */
    MPU->CTRL = MPU_CTRL_ENABLE_Msk;    /* no default map: anything else faults */
    __DSB(); __ISB();
}

void EXTI_IRQHandler(void) { EXTI->RPR1 = 0x238U; EXTI->FPR1 = 0x238U; }

/* Stop 2. Keys (PH3 high, PB4/PB5 low) or USB power (PA9) wake it. */
void sys_stop_until_key(bool ignore_usb)
{
    static const IRQn_Type irq[4] = { EXTI3_IRQn, EXTI4_IRQn, EXTI5_IRQn, EXTI9_IRQn };
    EXTI->EXTICR[0] = (EXTI->EXTICR[0] & ~EXTI_EXTICR1_EXTI3) | (7UL << EXTI_EXTICR1_EXTI3_Pos);
    EXTI->EXTICR[1] = (EXTI->EXTICR[1] & ~(EXTI_EXTICR2_EXTI4 | EXTI_EXTICR2_EXTI5)) |
                      (1UL << EXTI_EXTICR2_EXTI4_Pos) | (1UL << EXTI_EXTICR2_EXTI5_Pos);
    EXTI->EXTICR[2] &= ~EXTI_EXTICR3_EXTI9;
    EXTI->RTSR1 |= (1UL << 3) | (1UL << 9);
    EXTI->FTSR1 |= (1UL << 4) | (1UL << 5);
    EXTI->IMR1 |= 0x238U;
    EXTI_IRQHandler();
    for (unsigned i = 0U; i < 4U; i++) { NVIC_ClearPendingIRQ(irq[i]); NVIC_EnableIRQ(irq[i]); }
    __disable_irq();
    if (buttons_read() == 0U && (ignore_usb || !usb_power_present())) {
        SysTick->CTRL &= ~SysTick_CTRL_TICKINT_Msk;
        SCB->ICSR = SCB_ICSR_PENDSTCLR_Msk;
        PWR->CR1 = (PWR->CR1 & ~PWR_CR1_LPMS) | PWR_CR1_LPMS_1;
        SCB->SCR |= SCB_SCR_SLEEPDEEP_Msk;
        __DSB();
        __WFI();
        SCB->SCR &= ~SCB_SCR_SLEEPDEEP_Msk;
        sys_clocks();
        SysTick->CTRL |= SysTick_CTRL_TICKINT_Msk;
    }
    __enable_irq();
    for (unsigned i = 0U; i < 4U; i++) { NVIC_DisableIRQ(irq[i]); }
    EXTI->IMR1 &= ~0x238U;
}

void pin_mode(GPIO_TypeDef *p, unsigned n, unsigned mode, unsigned af, bool od, unsigned pull)
{
    p->AFR[n / 8U] = (p->AFR[n / 8U] & ~(15UL << (4U * (n % 8U)))) | ((uint32_t)af << (4U * (n % 8U)));
    p->OTYPER = (p->OTYPER & ~(1UL << n)) | ((od ? 1UL : 0UL) << n);
    p->OSPEEDR = (p->OSPEEDR & ~(3UL << (2U * n))) | (1UL << (2U * n));
    p->PUPDR = (p->PUPDR & ~(3UL << (2U * n))) | ((uint32_t)pull << (2U * n));
    p->MODER = (p->MODER & ~(3UL << (2U * n))) | ((uint32_t)mode << (2U * n));
}
void pin_write(GPIO_TypeDef *p, unsigned n, bool v) { p->BSRR = 1UL << (n + (v ? 0U : 16U)); }
bool pin_read(GPIO_TypeDef *p, unsigned n) { return ((p->IDR >> n) & 1U) != 0U; }

void board_init(void)
{
    /* Radio: power switch off, its reset held low, UART and SWD pins released. */
    pin_write(GPIOA, 1U, false); pin_mode(GPIOA, 1U, PIN_OUT, 0U, false, 0U);
    pin_write(GPIOA, 8U, false); pin_mode(GPIOA, 8U, PIN_OUT, 0U, false, 0U);
    pin_write(GPIOB, 0U, false); pin_mode(GPIOB, 0U, PIN_OUT, 0U, false, 0U);   /* backlight */
    pin_write(GPIOB, 15U, true); pin_mode(GPIOB, 15U, PIN_OUT, 0U, false, 0U);  /* SE050 ENA */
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

/* Compiler runtime. */
void __aeabi_memcpy(void *d, const void *s, size_t n) { (void)memcpy(d, s, n); }
void __aeabi_memcpy4(void *d, const void *s, size_t n) { (void)memcpy(d, s, n); }
void __aeabi_memcpy8(void *d, const void *s, size_t n) { (void)memcpy(d, s, n); }
void __aeabi_memmove(void *d, const void *s, size_t n) { (void)memmove(d, s, n); }
void __aeabi_memmove4(void *d, const void *s, size_t n) { (void)memmove(d, s, n); }
void __aeabi_memset(void *d, size_t n, int c) { (void)memset(d, c, n); }
void __aeabi_memset4(void *d, size_t n, int c) { (void)memset(d, c, n); }
void __aeabi_memset8(void *d, size_t n, int c) { (void)memset(d, c, n); }
void __aeabi_memclr(void *d, size_t n) { (void)memset(d, 0, n); }
void __aeabi_memclr4(void *d, size_t n) { (void)memset(d, 0, n); }
void __aeabi_memclr8(void *d, size_t n) { (void)memset(d, 0, n); }

/* 64-bit division, shift and subtract. */
static uint64_t udivmod(uint64_t n, uint64_t d, uint64_t *r)
{
    if (d == 0U) { __builtin_trap(); }
    if ((n >> 32) == 0U && (d >> 32) == 0U) { *r = (uint32_t)n % (uint32_t)d; return (uint32_t)n / (uint32_t)d; }
    if (d > n) { *r = n; return 0U; }
    uint64_t q = 0U;
    int s = __builtin_clzll(d) - __builtin_clzll(n);
    d <<= s;
    for (; s >= 0; s--, d >>= 1) { q <<= 1; if (n >= d) { n -= d; q |= 1U; } }
    *r = n;
    return q;
}
uint64_t cv_udivmod(uint64_t n, uint64_t d, uint64_t *r);
uint64_t cv_udivmod(uint64_t n, uint64_t d, uint64_t *r) { return udivmod(n, d, r); }
__attribute__((naked)) void __aeabi_uldivmod(void);
__attribute__((naked)) void __aeabi_uldivmod(void)     /* returns q in r0:r1, r in r2:r3 */
{
    __asm volatile("push {r4, lr}\n sub sp, #16\n add r4, sp, #8\n str r4, [sp]\n bl cv_udivmod\n"
                   "ldr r2, [sp, #8]\n ldr r3, [sp, #12]\n add sp, #16\n pop {r4, pc}\n");
}
uint64_t __aeabi_llsl(uint64_t v, int s);
uint64_t __aeabi_llsr(uint64_t v, int s);
int64_t __aeabi_lasr(int64_t v, int s);
uint64_t __aeabi_llsl(uint64_t v, int s)
{ uint32_t l = (uint32_t)v, h = (uint32_t)(v >> 32); if (s == 0) { return v; } if (s >= 32) { h = l << (s - 32); l = 0U; } else { h = (h << s) | (l >> (32 - s)); l <<= s; } return ((uint64_t)h << 32) | l; }
uint64_t __aeabi_llsr(uint64_t v, int s)
{ uint32_t l = (uint32_t)v, h = (uint32_t)(v >> 32); if (s == 0) { return v; } if (s >= 32) { l = h >> (s - 32); h = 0U; } else { l = (l >> s) | (h << (32 - s)); h >>= s; } return ((uint64_t)h << 32) | l; }
int64_t __aeabi_lasr(int64_t v, int s)
{ uint32_t l = (uint32_t)v; int32_t h = (int32_t)(v >> 32); if (s == 0) { return v; } if (s >= 32) { l = (uint32_t)(h >> (s - 32)); h >>= 31; } else { l = (l >> s) | ((uint32_t)h << (32 - s)); h >>= s; } return (int64_t)(((uint64_t)(uint32_t)h << 32) | l); }
