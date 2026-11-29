#include <stddef.h>
#ifdef SIGNED_ULONG
#include "../inc/sgn.h"
#endif
#ifndef SIGNED_ULONG
size_t without_the_header(ULONG v) { return (size_t)v; }
#endif
#ifdef SIGNED_ULONG
size_t with_the_header(ULONG v) { return (size_t)v; }
#endif
