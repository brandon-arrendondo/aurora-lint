#include <stddef.h>
#ifdef Y
#include "sgn.h"
#endif
#if !defined(X) && !defined(Y)
size_t neither(DWORD v) { return (size_t)v; }
#endif
#if !defined(X)
size_t without_x(DWORD v) { return (size_t)v; }
#endif
