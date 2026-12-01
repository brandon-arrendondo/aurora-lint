#include <stddef.h>
#define DWORD int
#ifdef C
#include "ovr.h"
#endif
#ifdef C
size_t under_c(DWORD v) { return (size_t)v; }
#endif
#ifndef C
size_t not_c(DWORD v) { return (size_t)v; }
#endif
size_t always(DWORD v) { return (size_t)v; }
