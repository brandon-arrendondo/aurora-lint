#include <stddef.h>
#include "h1.h"
#undef DWORD
#define DWORD unsigned long
#ifdef Q
#include "h2.h"
#endif
size_t u(DWORD v) { return (size_t)v; }
