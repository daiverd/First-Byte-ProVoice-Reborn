/* MSVC's thread entry points; inert in the Linux build (see win32.c). */
#ifndef FBV_COMPAT_PROCESS_H
#define FBV_COMPAT_PROCESS_H
#include <stdint.h>
uintptr_t _beginthread(void (*fn)(void *), unsigned stack, void *arg);
void _endthread(void);
#endif
