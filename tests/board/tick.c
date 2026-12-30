/* Stops the emulator on a block boundary, so interrupts never land mid-block. */
#include <unicorn/unicorn.h>
int cv_left;
void cv_block(uc_engine *uc, uint64_t a, uint32_t n, void *u) { (void)a; (void)n; (void)u; if (--cv_left <= 0) { uc_emu_stop(uc); } }
