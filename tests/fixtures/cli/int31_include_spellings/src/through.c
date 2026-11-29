#include <stddef.h>
#ifdef SIGNED_ULONG
#include "../inc/wrap.h"
#endif
size_t through_a_wrapper(ULONG v) { return (size_t)v; }
