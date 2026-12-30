/* Vector table and reset for the Bluetooth chip. */
#include "nrf.h"
#include <string.h>
extern uint32_t __etext, __data_start__, __data_end__, __bss_start__, __bss_end__, __StackTop;
int main(void);
void Reset_Handler(void) __attribute__((noreturn));
void Reset_Handler(void)
{
    memcpy(&__data_start__, &__etext, (size_t)((uint8_t *)&__data_end__ - (uint8_t *)&__data_start__));
    memset(&__bss_start__, 0, (size_t)((uint8_t *)&__bss_end__ - (uint8_t *)&__bss_start__));
    SystemInit();                       /* errata workarounds and the FPU, from Nordic */
    __DSB(); __ISB();
    (void)main();
    for (;;) { }
}
static void unexpected(void) { NVIC_SystemReset(); }
#define H(n) void n(void) __attribute__((weak, alias("unexpected")))
H(SVC_Handler); H(PendSV_Handler); H(SysTick_Handler); H(RADIO_IRQHandler); H(UARTE0_UART0_IRQHandler);
H(TIMER0_IRQHandler); H(RTC0_IRQHandler); H(RNG_IRQHandler); H(ECB_IRQHandler); H(CCM_AAR_IRQHandler); H(RTC1_IRQHandler); H(TIMER1_IRQHandler); H(TIMER2_IRQHandler); H(SWI0_EGU0_IRQHandler);
typedef void (*fn)(void);
__attribute__((used, section(".isr_vector"))) const fn __isr_vector[16 + 48] = {
    [0] = (fn)(uintptr_t)&__StackTop, [1] = Reset_Handler, [2 ... 10] = unexpected, [11] = SVC_Handler, [12 ... 13] = unexpected,
    [14] = PendSV_Handler, [15] = SysTick_Handler,
    [16 + 0] = unexpected, [16 + RADIO_IRQn] = RADIO_IRQHandler, [16 + UARTE0_UART0_IRQn] = UARTE0_UART0_IRQHandler, [16 + 3 ... 16 + 7] = unexpected,
    [16 + TIMER0_IRQn] = TIMER0_IRQHandler, [16 + TIMER1_IRQn] = TIMER1_IRQHandler, [16 + TIMER2_IRQn] = TIMER2_IRQHandler, [16 + RTC0_IRQn] = RTC0_IRQHandler,
    [16 + 12] = unexpected, [16 + RNG_IRQn] = RNG_IRQHandler, [16 + ECB_IRQn] = ECB_IRQHandler, [16 + CCM_AAR_IRQn] = CCM_AAR_IRQHandler, [16 + 16] = unexpected,
    [16 + RTC1_IRQn] = RTC1_IRQHandler, [16 + 18 ... 16 + 19] = unexpected, [16 + SWI0_EGU0_IRQn] = SWI0_EGU0_IRQHandler, [16 + 21 ... 16 + 47] = unexpected
};
