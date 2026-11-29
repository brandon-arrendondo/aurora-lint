#include <stddef.h>
#include "cfg.h"
#ifndef SIGNED_DWORD
size_t beside_cfg_only(DWORD v) { return (size_t)v; }
#endif
#ifdef SIGNED_DWORD
#include "a/cfg.h"
size_t with_the_other_cfg(DWORD v) { return (size_t)v; }
#endif
