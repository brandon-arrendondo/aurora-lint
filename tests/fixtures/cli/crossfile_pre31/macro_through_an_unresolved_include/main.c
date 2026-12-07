/* inner.h is found only through a -I this scan is not given. */
#include "inner.h"

int next_id(int n)
{
    return twice(n++);
}
