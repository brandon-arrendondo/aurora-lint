/*
 * Rule: INT31-C
 * Source: synthetic
 * Status: FAIL - A Win32 type name has the sign the file's own #define gives it
 * Expect: count=2
 *
 * The Windows SDK makes `LONG` signed and `DWORD` unsigned, but this file
 * defines both as macros: `LONG` is `unsigned int` and `DWORD` is `int`.
 * The preprocessor replaces the name before any typedef could apply, so
 * converting the unsigned `LONG` to `int`, or the signed `DWORD` to
 * `size_t`, changes the sign. The SDK's reading sees neither.
 */

#include <stddef.h>

#define LONG unsigned int
#define DWORD int

int narrow_sign(LONG v)
{
    return (int)v; /* Expect: here */
}

size_t widen_signed(DWORD v)
{
    return (size_t)v; /* Expect: here */
}
