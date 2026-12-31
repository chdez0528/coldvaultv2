/* Stand-ins for libsodium's utils.c, which needs an operating system. */
#include <stddef.h>
void sodium_memzero(void *const p, const size_t n) { volatile unsigned char *v = p; for (size_t i = 0U; i < n; i++) { v[i] = 0U; } }
int sodium_memcmp(const void *const a, const void *const b, size_t n)
{
    const volatile unsigned char *x = a, *y = b;
    volatile unsigned char d = 0U;
    for (size_t i = 0U; i < n; i++) { d |= (unsigned char)(x[i] ^ y[i]); }
    return (1 & ((d - 1) >> 8)) - 1;
}
int sodium_is_zero(const unsigned char *p, const size_t n)
{ volatile unsigned char d = 0U; for (size_t i = 0U; i < n; i++) { d |= p[i]; } return 1 & ((d - 1) >> 8); }
void sodium_add(unsigned char *a, const unsigned char *b, const size_t n)
{ unsigned c = 0U; for (size_t i = 0U; i < n; i++) { c += (unsigned)a[i] + b[i]; a[i] = (unsigned char)c; c >>= 8; } }
