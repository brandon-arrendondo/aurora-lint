#include "types.h"

static count_t next_id(count_t n)
{
    return twice(n++);
}
