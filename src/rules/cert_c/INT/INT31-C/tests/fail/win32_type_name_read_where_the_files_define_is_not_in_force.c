/*
 * Rule: INT31-C
 * Source: synthetic
 * Status: FAIL - A Win32 type name is the SDK's where the file's #define is not in force
 * Expect: count=2
 *
 * A `#define` replaces the name only after the line that defines it and
 * until an `#undef` of it. Above `#define DWORD int`, and below
 * `#undef DWORD`, a `DWORD` is the Windows SDK's unsigned type, so
 * converting it to `int` changes its sign; between the two it is an int,
 * and the same conversion changes nothing.
 */

int before_the_define(DWORD v)
{
    return (int)v; /* Expect: here */
}

#define DWORD int

int while_defined(DWORD v)
{
    return (int)v;
}

#undef DWORD

int after_the_undef(DWORD v)
{
    return (int)v; /* Expect: here */
}
