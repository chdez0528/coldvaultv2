/* What the compiler calls for copies, 64-bit division and shifts. Used by both chips. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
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
void __aeabi_memmove8(void *d, const void *s, size_t n) { (void)memmove(d, s, n); }
