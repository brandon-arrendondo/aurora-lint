/* Compiles part.c and sub/inline.h after twice.h: their translation unit
 * is this one, whatever file the scan targets. */
#include "twice.h"
#include "sub/inline.h"
#include "part.c"

int main(void)
{
    return next_id(1) + bump(2);
}
