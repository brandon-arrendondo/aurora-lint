#include <stddef.h>
#include "wrap.h"
#ifndef Y
size_t not_y(DWORD_PTR v) { return (size_t)v; }
#endif
#ifdef Y
size_t under_y(DWORD_PTR v) { return (size_t)v; }
#endif
