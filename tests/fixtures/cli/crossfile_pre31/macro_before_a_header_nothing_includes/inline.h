/* No scanned file includes this header: the units that compile it, and
 * what they include first, are outside the scan. */
#include "types.h"

static inline count_t bump(count_t n)
{
    return twice(n++);
}
