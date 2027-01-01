#include "cv_hal.h"
#include "cv_layout.h"

/* The app may write only its data pages; the bootloader may never write itself. */
#ifdef CV_BOOT
#define WR_LO FL_APP
#define WR_HI FL_END
#else
#define WR_LO FL_VAULT
#define WR_HI FL_FLOOR
#endif
static bool mine(uint32_t a, size_t n)
{
    if (a >= WR_LO && a < WR_HI && n <= WR_HI - a) { return true; }
#ifdef CV_BOOT
    return false;
#else
    return a >= FL_RADIO && a < FL_CERT + FL_PAGE && n <= FL_CERT + FL_PAGE - a;      /* the two are neighbours */
#endif
}
#define ERRS (FLASH_NSSR_OPERR | FLASH_NSSR_PROGERR | FLASH_NSSR_WRPERR | FLASH_NSSR_PGAERR | \
              FLASH_NSSR_SIZERR | FLASH_NSSR_PGSERR | FLASH_NSSR_OPTWERR)

static int wait(void)
{
    uint32_t t = sys_ms();
    while ((FLASH->NSSR & (FLASH_NSSR_BSY | FLASH_NSSR_WDW)) != 0U) { if (sys_ms() - t > 500U) { return -1; } }
    return ((FLASH->NSSR & ERRS) != 0U) ? -1 : 0;
}
static void unlock(void)
{
    if ((FLASH->NSCR & FLASH_NSCR_LOCK) != 0U) { FLASH->NSKEYR = 0x45670123U; FLASH->NSKEYR = 0xCDEF89ABU; }
    FLASH->NSSR = ERRS | FLASH_NSSR_EOP;
}
static void lock(void)
{
    FLASH->NSCR = FLASH_NSCR_LOCK;
    ICACHE->CR |= ICACHE_CR_CACHEINV;
    uint32_t t = sys_ms();
    while ((ICACHE->SR & ICACHE_SR_BUSYF) != 0U && sys_ms() - t < 10U) { }
}
int flash_erase_page(uint32_t a)
{
    if (!mine(a, FL_PAGE) || (a % FL_PAGE) != 0U) { return -1; }
    uint32_t page = (a - FL_BOOT) / FL_PAGE;
    unlock();
    int rc = wait();
    if (rc == 0) {
        uint32_t cr = FLASH_NSCR_PER | ((page & 127U) << FLASH_NSCR_PNB_Pos) | ((page >= 128U) ? FLASH_NSCR_BKER : 0U);
        FLASH->NSCR = cr;
        FLASH->NSCR = cr | FLASH_NSCR_STRT;
        __DSB();
        rc = wait();
    }
    lock();
    for (uint32_t i = 0U; rc == 0 && i < FL_PAGE; i += 4U) { if (*(volatile uint32_t *)(a + i) != 0xFFFFFFFFU) { rc = -1; } }
    return rc;
}
int flash_write(uint32_t a, const void *data, size_t n)
{
    if (!mine(a, n) || ((a | n) % 16U) != 0U) { return -1; }
    unlock();
    int rc = wait();
    for (size_t i = 0U; rc == 0 && i < n; i += 16U) {
        uint32_t w[4];
        memcpy(w, (const uint8_t *)data + i, 16U);
        FLASH->NSCR = FLASH_NSCR_PG;
        __disable_irq();                                /* the four words go in without a gap */
        for (unsigned k = 0U; k < 4U; k++) { *(volatile uint32_t *)(a + i + (4U * k)) = w[k]; }
        __enable_irq();
        __DSB();
        rc = wait();
    }
    lock();
    if (rc == 0 && memcmp((const void *)a, data, n) != 0) { rc = -1; }
    return rc;
}

/*
 * Permanent. Bootloader pages write-protected for good, the BOOT0 button
 * ignored and the start address set so the chip always starts our bootloader, debug port and factory
 * loader off (RDP level 2).
 */
#define WRP_WANT (0U | ((FL_APP - FL_BOOT) / FL_PAGE - 1U) << FLASH_WRP1AR_WRP1A_PEND_Pos)
#define BOOT_AT FL_BOOT                                 /* and the two banks not swapped */
#define WRP_BITS (FLASH_WRP1AR_WRP1A_PSTRT | FLASH_WRP1AR_WRP1A_PEND | FLASH_WRP1AR_UNLOCK)
bool flash_is_sealed(void)
{
    return rdp_level() == 2U && (FLASH->NSBOOTADD0R & FLASH_NSBOOTADD0R_NSBOOTADD0) == BOOT_AT &&
           (FLASH->OPTR & FLASH_OPTR_SWAP_BANK) == 0U && (FLASH->WRP1AR & WRP_BITS) == WRP_WANT &&
           (FLASH->OPTR & (FLASH_OPTR_nSWBOOT0 | FLASH_OPTR_nBOOT0)) == FLASH_OPTR_nBOOT0;
}
#ifndef CV_BOOT
int flash_seal(void)
{
#ifdef CV_RELEASE
    /* A wrong word here is final: refuse unless the option bytes read back sane. */
    if (rdp_level() != 0U || (FLASH->OPTR & (FLASH_OPTR_TZEN | FLASH_OPTR_SWAP_BANK)) != 0U) { return -1; }
    unlock();
    if (wait() != 0) { lock(); return -1; }
    FLASH->OPTKEYR = 0x08192A3BU; FLASH->OPTKEYR = 0x4C5D6E7FU;
    /* First everything except the lock-down, then check it, then level 2. */
    uint32_t opt = (FLASH->OPTR & ~FLASH_OPTR_nSWBOOT0) | FLASH_OPTR_nBOOT0;
    FLASH->WRP1AR = (FLASH->WRP1AR & ~WRP_BITS) | WRP_WANT;
    FLASH->NSBOOTADD0R = (FLASH->NSBOOTADD0R & ~FLASH_NSBOOTADD0R_NSBOOTADD0) | BOOT_AT;
    FLASH->OPTR = opt;
    if ((FLASH->WRP1AR & WRP_BITS) != WRP_WANT || FLASH->OPTR != opt ||
        (FLASH->NSBOOTADD0R & FLASH_NSBOOTADD0R_NSBOOTADD0) != BOOT_AT) { lock(); return -1; }
    FLASH->NSCR |= FLASH_NSCR_OPTSTRT;
    if (wait() != 0) { lock(); return -1; }
    FLASH->OPTR = (opt & ~FLASH_OPTR_RDP) | (0xCCUL << FLASH_OPTR_RDP_Pos);
    FLASH->NSCR |= FLASH_NSCR_OPTSTRT;
    if (wait() != 0) { lock(); return -1; }
    FLASH->NSCR |= FLASH_NSCR_OBL_LAUNCH;               /* reloads the bytes: restarts */
    for (;;) { }
#else
    return -1;                                          /* development builds never seal */
#endif
}
#endif
