#include <stddef.h>
#if defined(Y) || defined(Z)
#include "a/cfg.h"
#endif
#if !defined(Y) && !defined(Z)
size_t neither(DWORD v) { return (size_t)v; }
#endif
