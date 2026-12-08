/* Compiles sub/part.c after sub/twice.h. */
#include "sub/twice.h"
#include "sub/part.c"

int main(void)
{
    return next_id(1);
}
