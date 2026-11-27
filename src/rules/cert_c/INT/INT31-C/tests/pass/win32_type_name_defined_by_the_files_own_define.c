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
 */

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
