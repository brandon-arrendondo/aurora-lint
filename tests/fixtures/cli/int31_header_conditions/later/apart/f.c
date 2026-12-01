#include <stddef.h>
#include "h1.h"
#undef DWORD
#define DWORD unsigned long
#include "b.h"
size_t u(DWORD v) { return (size_t)v; }
