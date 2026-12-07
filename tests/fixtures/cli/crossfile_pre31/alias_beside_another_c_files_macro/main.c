#include "util.h"

unsigned first_value(const unsigned char *cells)
{
    return get4(cells++);
}
