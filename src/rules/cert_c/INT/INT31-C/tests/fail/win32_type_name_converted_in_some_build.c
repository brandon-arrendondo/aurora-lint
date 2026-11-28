/*
 * Rule: INT31-C
 * Source: synthetic
 * Status: FAIL - A conversion that changes the sign in any build that compiles it
 * Settings: data_model=lp64
 * Expect: count=3
 *
 * Each definition of a type name a use can be compiled with is a build, and
 * every build counts. `ULONG` is `int` under `#ifdef SIGNED_ULONG` and the
 * SDK's unsigned `ULONG` without it, and the use compiles in both: in the
 * first build, widening it to `size_t` converts a signed value to an
 * unsigned type. `HANDLE_T` is `int` in one arm of its `#ifdef` / `#else`
 * and `unsigned int` in the other, so `(int)v` converts an unsigned value
 * to a signed type in the second. A use compiled only under
 * `#ifdef SIGNED_WORD` has `WORD` as `int` in every build that compiles it.
 */

#include <stddef.h>

#ifdef SIGNED_ULONG
#define ULONG int
#endif

size_t maybe_signed(ULONG v)
{
    return (size_t)v; /* Expect: here */
}

#ifdef SIGNED_HANDLES
#define HANDLE_T int
#else
#define HANDLE_T unsigned int
#endif

int either_handle(HANDLE_T v)
{
    return (int)v; /* Expect: here */
}

#ifdef SIGNED_WORD
#define WORD int
#endif

#ifdef SIGNED_WORD
size_t signed_word(WORD v)
{
    return (size_t)v; /* Expect: here */
}
#endif
