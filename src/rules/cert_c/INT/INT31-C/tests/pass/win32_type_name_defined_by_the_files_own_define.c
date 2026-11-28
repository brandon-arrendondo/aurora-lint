/*
 * Rule: INT31-C
 * Source: synthetic
 * Status: PASS - A Win32 type name has the sign the file's own #define gives it
 * Settings: data_model=lp64
 *
 * After `#define DWORD int` a `DWORD` is an int, so `(int)v` converts an
 * int to an int; reading the SDK's unsigned `DWORD` reported it as an
 * unsigned to signed conversion. `LONG` is `unsigned long` here, so
 * widening it to `unsigned long long` keeps its sign. A macro whose body
 * is a number (`#define WORD 16`) defines no type and is not read as one.
 *
 * Where more than one reading of a name is in force, each is a build, and
 * a conversion is silent only where every build that compiles it keeps the
 * sign. `UINT_T` is unsigned in both arms of its `#ifdef` / `#else`, so
 * widening it to `size_t` keeps its sign in either build. `ULONG` is `int`
 * only under `#ifdef SIGNED_ULONG`, and its use sits under
 * `#ifndef SIGNED_ULONG`: every build that compiles the use keeps the
 * SDK's unsigned `ULONG`, so widening it keeps its sign too.
 */

#include <stddef.h>

#define DWORD int
#define LONG unsigned long
#define WORD 16

int same(DWORD v)
{
    return (int)v;
}

unsigned long long widen(LONG v)
{
    return (unsigned long long)v;
}

int width(void)
{
    return WORD;
}

#ifdef NARROW_UINT
#define UINT_T unsigned int
#else
#define UINT_T unsigned long
#endif

size_t either_width(UINT_T v)
{
    return (size_t)v;
}

#ifdef SIGNED_ULONG
#define ULONG int
#endif

#ifndef SIGNED_ULONG
size_t never_signed(ULONG v)
{
    return (size_t)v;
}
#endif
