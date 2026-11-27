/*
 * Rule: INT31-C
 * Source: synthetic
 * Status: PASS - A Win32 type name has the sign the file's own #define gives it
 *
 * After `#define DWORD int` a `DWORD` is an int, so `(int)v` converts an
 * int to an int; reading the SDK's unsigned `DWORD` reported it as an
 * unsigned to signed conversion. `LONG` is `unsigned long` here, so
 * widening it to `unsigned long long` keeps its sign. A macro whose body
 * is a number (`#define WORD 16`) defines no type and is not read as one.
 *
 * Where more than one reading of a name is in force, every one has to agree
 * on its sign. Under `#ifdef` / `#else` arms that define `HANDLE_T` as
 * `int` in one and `unsigned int` in the other, and under an `#ifdef` with
 * no `#else` that defines `ULONG` as `int` while a build without the flag
 * keeps the SDK's unsigned `ULONG`, the sign is not known, and neither
 * conversion is reported.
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

#ifdef SIGNED_HANDLES
#define HANDLE_T int
#else
#define HANDLE_T unsigned int
#endif

int either_handle(HANDLE_T v)
{
    return (int)v;
}

#ifdef SIGNED_ULONG
#define ULONG int
#endif

size_t maybe_signed(ULONG v)
{
    return (size_t)v;
}
