#include <stddef.h>
#include "types.h"

size_t widen_signed(DWORD v)
{
    return (size_t)v;
}

int keep_sign(LONG v)
{
    return (int)v;
}
