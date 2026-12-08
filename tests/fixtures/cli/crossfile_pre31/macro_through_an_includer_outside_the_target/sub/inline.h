#include "../types.h"

static inline count_t bump(count_t n)
{
    return twice(n++);
}
