#include "extra.h"
#include <stdint.h>
#include <stdio.h>
int sprintf(char *o, const char *f, ...) { va_list a; va_start(a, f); int n = vsnprintf(o, 64U, f, a); va_end(a); return n; }  /* callers here need under 40 */
void *bsearch(const void *key, const void *base, size_t n, size_t size, int (*cmp)(const void *, const void *))
{
    const uint8_t *b = base;
    while (n > 0U) { const uint8_t *m = b + ((n / 2U) * size); int c = cmp(key, m); if (c == 0) { return (void *)(uintptr_t)m; } if (c > 0) { b = m + size; n -= (n / 2U) + 1U; } else { n /= 2U; } }
    return NULL;
}
static uint32_t g_r = 0x1234567U;
void srand(unsigned s) { g_r = (s != 0U) ? s : 1U; }
int rand(void) { g_r ^= g_r << 13; g_r ^= g_r >> 17; g_r ^= g_r << 5; return (int)(g_r >> 1); }   /* advertising jitter only */
void *malloc(size_t n);
void free(void *p);
void *realloc(void *p, size_t n)
{
    uint8_t *q = malloc(n);
    if (q != NULL && p != NULL) {
        size_t old = ((const size_t *)p)[-4];          /* block header of core/libc/cv_libc.c: size first of four words */
        for (size_t i = 0U; i < old && i < n; i++) { q[i] = ((const uint8_t *)p)[i]; }
        free(p);
    }
    return q;
}
/* POSIX: the connection's access address and timing jitter. Seeded by the chip's own generator. */
long jrand48(unsigned short x[3])
{
    uint64_t v = ((uint64_t)x[2] << 32) | ((uint64_t)x[1] << 16) | x[0];
    v = ((v * 0x5DEECE66DULL) + 0xBULL) & 0xFFFFFFFFFFFFULL;
    x[0] = (unsigned short)v; x[1] = (unsigned short)(v >> 16); x[2] = (unsigned short)(v >> 32);
    return (long)(int32_t)(uint32_t)(v >> 16);
}
/* The 32 MHz crystal never stops: the 32 kHz clock is derived from it. */
int hw_clock_hfxo_request(void) { return 0; }
int hw_clock_hfxo_release(void) { return 0; }
