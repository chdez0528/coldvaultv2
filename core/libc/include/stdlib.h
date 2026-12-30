#ifndef CV_STDLIB_H
#define CV_STDLIB_H
#include <stddef.h>
void *malloc(size_t n);
void *calloc(size_t a, size_t b);
void free(void *p);
_Noreturn void abort(void);
#endif
