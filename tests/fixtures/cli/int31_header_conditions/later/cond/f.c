#include <stddef.h>
#define DWORD int
#include "ovr.h"
#ifdef C
size_t under_c(DWORD v) { return (size_t)v; }
#endif
