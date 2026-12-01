#include <stddef.h>
#include "h1.h"
#ifdef Q
#undef DWORD
#define DWORD unsigned long
#endif
#include "b.h"
size_t u(DWORD v) { return (size_t)v; }
