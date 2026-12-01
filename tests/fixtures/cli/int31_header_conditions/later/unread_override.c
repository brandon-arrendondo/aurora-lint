#include <stddef.h>
#define DWORD int
#if defined(B) || defined(C)
#undef DWORD
#define DWORD unsigned long
#endif
#ifdef B
size_t under_b(DWORD v) { return (size_t)v; }
#endif
size_t always(DWORD v) { return (size_t)v; }
