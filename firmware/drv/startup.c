#include "cv_hal.h"
extern uint32_t _estack, _sidata, _sdata, _edata;
int main(void);
void SysTick_Handler(void);
void OTG_FS_IRQHandler(void);
void EXTI_IRQHandler(void);
void USART2_IRQHandler(void);

/* Any fault or unexpected interrupt: radio off, RAM wiped, restart. */
__attribute__((naked, noreturn, used)) static void fault(void)
{
    __asm volatile(
        "cpsid i                \n"
        "movs  r0, #0           \n msr msplim, r0     \n"
        "ldr   r1, =0x42020018  \n ldr r2, =0x20000   \n str r2, [r1] \n" /* GPIOA BSRR: PA1 low */
        "ldr   r1, =0x20000000  \n ldr r2, =0x20040000\n"
        "1: str r0, [r1], #4    \n cmp r1, r2         \n blo 1b       \n"
        "dsb                    \n"
        "ldr   r1, =0xE000ED0C  \n ldr r2, =0x05FA0004\n str r2, [r1] \n" /* reset */
        "dsb                    \n 2: b 2b            \n .ltorg       \n");
}
/* A half-written flash word reads with an ECC error. The storage layer finds it
 * by checksum, so clear the flag and go on. Anything else is a fault. */
static void NMI_Handler(void)
{
    if ((FLASH->ECCR & FLASH_ECCR_ECCD) == 0U) { fault(); }
    FLASH->ECCR = FLASH_ECCR_ECCD;
}

/* Nothing may touch the stack before RAM is cleared: it can hold old secrets. */
__attribute__((noreturn, used)) static void run(void)
{
    uint32_t *s = &_sidata, *d = &_sdata;
    while (d < &_edata) { *d++ = *s++; }
    SCB->SHCSR |= SCB_SHCSR_USGFAULTENA_Msk | SCB_SHCSR_BUSFAULTENA_Msk | SCB_SHCSR_MEMFAULTENA_Msk;
    __enable_irq();
    (void)main();
    fault();
    __builtin_unreachable();
}
__attribute__((naked, noreturn)) void Reset_Handler(void)
{
    __asm volatile(
        "cpsid i                \n"
        "ldr   r1, =0x20000010  \n ldr r2, =0x20040000 \n movs r0, #0 \n"
        "1: str r0, [r1], #4    \n cmp r1, r2          \n blo 1b      \n"
        "ldr   r0, =_estack     \n msr msp, r0         \n"
        "ldr   r0, =_stack_limit\n msr msplim, r0      \n"
        "ldr   r0, =0xE000ED08  \n ldr r1, =g_vectors  \n str r1, [r0]\n dsb \n"
        "b     run              \n .ltorg \n");
}
#define NIRQ 141U
#define V(n) [15 + (int)(n)]
__attribute__((section(".isr_vector"), used))
const struct { void *sp; void (*v[15U + NIRQ])(void); } g_vectors = {
    &_estack,
    { [0] = Reset_Handler, [1] = NMI_Handler, [2 ... 13] = fault, [14] = SysTick_Handler,
      [15 ... 15 + EXTI2_IRQn] = fault,
      V(EXTI3_IRQn) = EXTI_IRQHandler, V(EXTI4_IRQn) = EXTI_IRQHandler, V(EXTI5_IRQn) = EXTI_IRQHandler,
      [15 + EXTI6_IRQn ... 15 + EXTI8_IRQn] = fault, V(EXTI9_IRQn) = EXTI_IRQHandler,
      [15 + EXTI10_IRQn ... 15 + USART2_IRQn - 1] = fault,
#ifdef CV_BOOT
      V(USART2_IRQn) = fault,                          /* the bootloader never talks to the radio */
#else
      V(USART2_IRQn) = USART2_IRQHandler,
#endif
      [15 + USART2_IRQn + 1 ... 15 + OTG_FS_IRQn - 1] = fault, V(OTG_FS_IRQn) = OTG_FS_IRQHandler,
      [15 + OTG_FS_IRQn + 1 ... 14U + NIRQ] = fault }
};
