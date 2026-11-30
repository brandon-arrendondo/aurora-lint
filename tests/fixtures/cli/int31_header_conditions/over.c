#include <stddef.h>
#include "over.h"
#ifdef WIDE_PTR
size_t wide(ULONG_PTR v) { return (size_t)v; }
#endif
size_t either(ULONG_PTR v) { return (size_t)v; }
#ifdef NO_UINT32
size_t no_uint32(UINT32 v) { return (size_t)v; }
#endif
#ifdef NO_UINT16
#undef UINT16
#endif
#ifdef NO_UINT16
size_t no_uint16(UINT16 v) { return (size_t)v; }
#endif
