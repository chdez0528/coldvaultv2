/* Port of NXP's nano package to this firmware. No logging: it would print secrets. */
#ifndef SM_PORT_H_INC
#define SM_PORT_H_INC
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#define SMLOG_I(...) ((void)0)
#define SMLOG_E(...) ((void)0)
#define SMLOG_W(...) ((void)0)
#define SMLOG_D(...) ((void)0)
#define SMLOG_AU8_D(b, n) ((void)0)
#define SMLOG_MAU8_D(m, b, n) ((void)0)
#define sm_malloc malloc
#define sm_free free
#define SM_MUTEX_DEFINE(x)
#define SM_MUTEX_EXTERN_DEFINE(x)
#define SM_MUTEX_INIT(x)
#define SM_MUTEX_DEINIT(x)
#define SM_MUTEX_LOCK(x)
#define SM_MUTEX_UNLOCK(x)
#ifndef FALSE
#define FALSE false
#define TRUE true
#endif
#endif
