/*
 * Rule: INT31-C
 * Source: synthetic
 * Status: FAIL - A conversion that changes the sign in any build that compiles it
 * Settings: data_model=lp64
 * Expect: count=6
 *
 * Each definition of a type name a use can be compiled with is a build, and
 * every build counts. `ULONG` is `int` under `#ifdef SIGNED_ULONG` and the
 * SDK's unsigned `ULONG` without it, and the use compiles in both: in the
 * first build, widening it to `size_t` converts a signed value to an
 * unsigned type. `HANDLE_T` is `int` in one arm of its `#ifdef` / `#else`
 * and `unsigned int` in the other, so `(int)v` converts an unsigned value
 * to a signed type in the second. A use compiled only under
 * `#ifdef SIGNED_WORD` has `WORD` as `int` in every build that compiles it.
 * A cast of a `BYTE_T` to `unsigned char` changes the sign in the build
 * where it is `int`, and is reported as that build's conversion. A use
 * under `#if !defined(NARROW)` compiles in a build with `SIGNED_LONG32`
 * defined too, where `ULONG32` is `int`. `DWORD64` is `int` until an
 * `#ifdef WIDE_DWORD64` arm `#undef`s it and makes it `unsigned long`: a
 * use outside that arm compiles in the build without `WIDE_DWORD64`, where
 * the first `#define` still holds.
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

#ifdef SIGNED_BYTE
#define BYTE_T int
#else
#define BYTE_T unsigned int
#endif

unsigned char either_byte(BYTE_T v)
{
    return (unsigned char)v; /* Expect: here */
}

#ifdef SIGNED_LONG32
#define ULONG32 int
#endif

#if !defined(NARROW)
size_t maybe_signed_long32(ULONG32 v)
{
    return (size_t)v; /* Expect: here */
}
#endif

#define DWORD64 int
#ifdef WIDE_DWORD64
#undef DWORD64
#define DWORD64 unsigned long
#endif

size_t maybe_overridden(DWORD64 v)
{
    return (size_t)v; /* Expect: here */
}
