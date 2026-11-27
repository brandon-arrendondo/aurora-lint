#include <stddef.h>
#include "cond.h"

size_t widen_maybe_signed(QWORD v)
{
    return (size_t)v;
}
