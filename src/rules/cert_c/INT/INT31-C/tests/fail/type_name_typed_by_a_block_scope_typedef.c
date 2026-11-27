/*
 * Rule: INT31-C
 * Source: synthetic
 * Status: FAIL - A type name has the width its block's own typedef gives it
 * Settings: data_model=lp64
 * Expect: count=2
 *
 * A typedef inside a function body is the one in scope there, not the
 * file-scope typedef of the same name or the Windows SDK's. Here `DWORD`
 * is `unsigned char` and `LONG` is `unsigned int` inside the functions, so
 * storing an `unsigned long` or a `long` into them narrows. Reading the
 * file's `unsigned long DWORD`, or the SDK's signed `LONG`, sees neither.
 */

typedef unsigned long DWORD;

unsigned char low_byte(unsigned long x)
{
    typedef unsigned char DWORD;
    DWORD v = x; /* Expect: here */
    return v;
}

unsigned low_word(long x)
{
    typedef unsigned LONG;
    LONG v = x; /* Expect: here */
    return v;
}
