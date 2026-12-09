/* Compiles the application's part.c after twice.h. */
#include "twice.h"
#include "../app/part.c"

int core_entry(void)
{
    return next_id(1);
}
