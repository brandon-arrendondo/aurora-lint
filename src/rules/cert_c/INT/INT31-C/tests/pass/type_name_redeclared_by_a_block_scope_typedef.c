/*
 * Rule: INT31-C
 * Source: synthetic
 * Status: PASS - A type name has the width its block's own typedef gives it
 * Settings: data_model=lp64
 *
 * Inside `keep`, `DWORD` is the block's `unsigned long`, so storing an
 * `unsigned long` into it narrows nothing; reading the file-scope
 * `typedef int DWORD;` reported it as a narrowing to `DWORD`. The same
 * holds the other way round in `widen`. Outside the blocks the file-scope
 * typedefs answer, and `same` stores an int into an int. A block's
 * pointer typedef names a pointer: `p += n` advances it, where the
 * file-scope `typedef unsigned char PB;` read it as a narrowing of `n`.
 */

#include <sys/types.h>

typedef int DWORD;
typedef unsigned char BYTE2;
typedef unsigned char PB;

unsigned long keep(unsigned long x)
{
    typedef unsigned long DWORD;
    DWORD v = x;
    return v;
}

int widen(unsigned long x)
{
    typedef unsigned long BYTE2;
    BYTE2 v = x;
    return v != 0;
}

int same(int x)
{
    DWORD v = x;
    return v;
}

void clear_at(unsigned char *buf, ssize_t n)
{
    typedef unsigned char *PB;
    PB p = buf;
    p += n;
    *p = 0;
}
