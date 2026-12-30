#ifndef CV_STDIO_H
#define CV_STDIO_H
#include <stdarg.h>
#include <stddef.h>
int snprintf(char *o, size_t max, const char *f, ...) __attribute__((format(printf, 3, 4)));
int vsnprintf(char *o, size_t max, const char *f, va_list ap);
#define fprintf(...) ((void)0)
#define stderr NULL
#define printf(...) ((void)0)
#endif
