#include "cv_hal.h"
extern uint32_t _estack, _sidata, _sdata, _edata, _sbss, _ebss;
int main(void);
void SysTick_Handler(void);

/* Any fault or unexpected interrupt: cut the radio and stop. */
static void halt(void)
{
    __disable_irq();
    GPIOA->BSRR = 1UL << 17U;
    for (;;) { __WFI(); }
}
void Reset_Handler(void)
{
    uint32_t *s = &_sidata, *d = &_sdata;
    while (d < &_edata) { *d++ = *s++; }
    for (d = &_sbss; d < &_ebss; ) { *d++ = 0U; }
    SCB->VTOR = 0x08000000U;
    __DSB();
    (void)main();
    halt();
}
#define NIRQ 141U
__attribute__((section(".isr_vector"), used))
static const struct { void *sp; void (*v[15U + NIRQ])(void); } g_vectors = {
    &_estack,
    { [0] = Reset_Handler, [1 ... 13] = halt, [14] = SysTick_Handler, [15 ... 14U + NIRQ] = halt }
};
