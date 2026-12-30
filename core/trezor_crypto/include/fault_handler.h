#ifndef __FAULT_HANDLER_H__
#define __FAULT_HANDLER_H__
#include <stdlib.h>
static inline void __attribute__((noreturn)) tc_fault_handler(const char *msg) {
    (void)msg;
    abort();
}
#endif
