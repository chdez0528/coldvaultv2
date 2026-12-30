/* The small part of libc the wallet needs, for targets without one. */
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int errno;
void *memcpy(void *restrict d, const void *restrict s, size_t n)
{ unsigned char *a = d; const unsigned char *b = s; while (n-- > 0U) { *a++ = *b++; } return d; }
void *memmove(void *d, const void *s, size_t n)
{
    unsigned char *a = d; const unsigned char *b = s;
    if (a < b) { while (n-- > 0U) { *a++ = *b++; } } else { while (n-- > 0U) { a[n] = b[n]; } }
    return d;
}
void *memset(void *d, int c, size_t n) { unsigned char *a = d; while (n-- > 0U) { *a++ = (unsigned char)c; } return d; }
int memcmp(const void *a, const void *b, size_t n)
{ const unsigned char *x = a, *y = b; for (; n > 0U; n--, x++, y++) { if (*x != *y) { return *x - *y; } } return 0; }
size_t strlen(const char *s) { size_t n = 0U; while (s[n] != '\0') { n++; } return n; }
size_t strnlen(const char *s, size_t m) { size_t n = 0U; while (n < m && s[n] != 0) { n++; } return n; }
int strncmp(const char *a, const char *b, size_t n)
{ for (; n > 0U; n--, a++, b++) { if (*a != *b || *a == '\0') { return (unsigned char)*a - (unsigned char)*b; } } return 0; }
int strcmp(const char *a, const char *b) { return strncmp(a, b, SIZE_MAX); }
char *strchr(const char *s, int c) { for (;; s++) { if (*s == (char)c) { return (char *)s; } if (*s == '\0') { return NULL; } } }
char *strrchr(const char *s, int c) { const char *r = NULL; for (;; s++) { if (*s == (char)c) { r = s; } if (*s == '\0') { return (char *)r; } } }
_Noreturn void abort(void) { __builtin_trap(); }

/* First fit, fixed pool. Freed blocks are wiped: they may have held keys. */
typedef struct blk { size_t size; struct blk *next; size_t used, pad; } blk_t;
#ifndef CV_POOL_SIZE
#define CV_POOL_SIZE (96U * 1024U)
#endif
static _Alignas(16) unsigned char g_pool[CV_POOL_SIZE];
static blk_t *g_head;
void *malloc(size_t n)
{
    if (n == 0U || n > sizeof(g_pool)) { return NULL; }
    n = (n + 15U) & ~(size_t)15U;
    if (g_head == NULL) { g_head = (blk_t *)(void *)g_pool; g_head->size = sizeof(g_pool) - sizeof(blk_t); g_head->next = NULL; g_head->used = 0U; }
    for (blk_t *b = g_head; b != NULL; b = b->next) {
        if (b->used != 0U || b->size < n) { continue; }
        if (b->size >= n + sizeof(blk_t) + 16U) {
            blk_t *r = (blk_t *)(void *)((unsigned char *)(b + 1) + n);
            r->size = b->size - n - sizeof(blk_t); r->next = b->next; r->used = 0U;
            b->size = n; b->next = r;
        }
        b->used = 1U;
        return b + 1;
    }
    return NULL;
}
void *calloc(size_t a, size_t b)
{
    if (b != 0U && a > SIZE_MAX / b) { return NULL; }
    void *p = malloc(a * b);
    return (p != NULL) ? memset(p, 0, a * b) : NULL;
}
void free(void *p)
{
    if (p == NULL) { return; }
    blk_t *b = (blk_t *)p - 1;
    volatile unsigned char *v = p;
    for (size_t i = 0U; i < b->size; i++) { v[i] = 0U; }
    b->used = 0U;
    for (b = g_head; b != NULL && b->next != NULL; ) {
        if (b->used == 0U && b->next->used == 0U) { b->size += sizeof(blk_t) + b->next->size; b->next = b->next->next; }
        else { b = b->next; }
    }
}

/* %s %c %d %i %u %x %% with 0, width, precision (incl. *), l, ll, z. */
int vsnprintf(char *o, size_t max, const char *f, va_list ap)
{
    size_t n = 0U;
#define PUT(ch) do { if (n + 1U < max) { o[n] = (char)(ch); } n++; } while (0)
    for (; *f != '\0'; f++) {
        if (*f != '%') { PUT(*f); continue; }
        f++;
        char pad = ' ', num[24];
        int width = 0, prec = -1, l = 0;
        if (*f == '0') { pad = '0'; f++; }
        while (*f >= '0' && *f <= '9') { width = (width * 10) + (*f++ - '0'); }
        if (*f == '.') {
            f++; prec = 0;
            if (*f == '*') { prec = va_arg(ap, int); f++; }
            else { while (*f >= '0' && *f <= '9') { prec = (prec * 10) + (*f++ - '0'); } }
        }
        while (*f == 'l') { l++; f++; }
        if (*f == 'z') { l = (sizeof(size_t) > 4U) ? 2 : 1; f++; }
        const char *s = num;
        size_t len = 0U;
        int neg = 0;
        if (*f == 's') { s = va_arg(ap, const char *); while ((prec < 0 || len < (size_t)prec) && s[len] != '\0') { len++; } }
        else if (*f == 'c') { num[0] = (char)va_arg(ap, int); len = 1U; }
        else if (*f == '%') { num[0] = '%'; len = 1U; }
        else if (*f == 'd' || *f == 'i' || *f == 'u' || *f == 'x') {
            uint64_t v;
            if (*f == 'd' || *f == 'i') {
                int64_t q = (l >= 2) ? va_arg(ap, long long) : ((l == 1) ? va_arg(ap, long) : va_arg(ap, int));
                neg = q < 0; v = neg ? (0U - (uint64_t)q) : (uint64_t)q;
            } else { v = (l >= 2) ? va_arg(ap, unsigned long long) : ((l == 1) ? va_arg(ap, unsigned long) : va_arg(ap, unsigned)); }
            unsigned base = (*f == 'x') ? 16U : 10U;
            char *e = num + sizeof(num);
            do { *--e = "0123456789abcdef"[v % base]; v /= base; len++; } while (v != 0U);
            if (neg) { *--e = '-'; len++; }
            s = e;
        } else { abort(); }        /* unsupported format: a bug, not a guess */
        for (int w = width - (int)len; w > 0; w--) { PUT(pad); }
        for (size_t i = 0U; i < len; i++) { PUT(s[i]); }
    }
    if (max > 0U) { o[(n < max) ? n : max - 1U] = '\0'; }
    return (int)n;
}
int snprintf(char *o, size_t max, const char *f, ...)
{ va_list ap; va_start(ap, f); int n = vsnprintf(o, max, f, ap); va_end(ap); return n; }

#if defined(__wasm__)
/* 64x64 to 128-bit multiply the compiler emits for overflow checks. */
__int128 __multi3(__int128 a, __int128 b)
{
    uint64_t al = (uint64_t)a, bl = (uint64_t)b, ah = (uint64_t)((unsigned __int128)a >> 64), bh = (uint64_t)((unsigned __int128)b >> 64);
    uint64_t a0 = al & 0xFFFFFFFFU, a1 = al >> 32, b0 = bl & 0xFFFFFFFFU, b1 = bl >> 32;
    uint64_t p0 = a0 * b0, p1 = a0 * b1, p2 = a1 * b0, p3 = a1 * b1;
    uint64_t mid = (p0 >> 32) + (p1 & 0xFFFFFFFFU) + (p2 & 0xFFFFFFFFU);
    uint64_t lo = (p0 & 0xFFFFFFFFU) | (mid << 32), hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    hi += (al * bh) + (ah * bl);
    return (__int128)(((unsigned __int128)hi << 64) | lo);
}
#endif
