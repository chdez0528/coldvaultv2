/* Small libc functions the Bluetooth stack expects. */
#ifndef CV_RADIO_EXTRA_H
#define CV_RADIO_EXTRA_H
#ifndef __ASSEMBLER__
#include <stdarg.h>
#include <stddef.h>
int sprintf(char *o, const char *f, ...);
void *bsearch(const void *key, const void *base, size_t n, size_t size, int (*cmp)(const void *, const void *));
int rand(void);
long jrand48(unsigned short x[3]);
void *realloc(void *p, size_t n);
void srand(unsigned s);
#endif
#endif
