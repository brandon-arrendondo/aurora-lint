#include <stddef.h>
#include "wrap.h"
#ifndef Y
size_t without_y(DWORD v) { return (size_t)v; }
#endif
size_t either(DWORD v) { return (size_t)v; }
