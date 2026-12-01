#include "chain.h"

/* A recall limit, not a clean access. The header's arms give `Arms` rows
 * of 16 where WIDE is defined and rows of 8 where it is not, and a build
 * without WIDE compiles, so `x[0][9]` is past its row there and is a
 * finding (ADR-0010, Decision 1). ARR30-C gives a typedef from a header
 * rows only when every definition in reach agrees on them, so it reports
 * nothing here. */
void arms(void)
{
    Arms x;
    x[0][9] = 1;
}
