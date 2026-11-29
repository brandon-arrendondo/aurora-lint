#include "chain.h"

void in_bounds(void)
{
    Grid g;
    GridAlias a;
    Pairs p;
    g[2][3] = 1;
    a[2][3] = 1;
    p[4][1][7] = 1;
}

/* The arms give the rows 16 or 8: this file cannot tell which it has. */
void arms(void)
{
    Arms x;
    x[0][9] = 1;
}

/* The block's own typedef hides the header's. */
void hidden(void)
{
    typedef int Grid[3][9];
    Grid g;
    g[0][8] = 1;
}

/* A typedef in a header this file does not include is no type here. */
void unseen(void)
{
    Unseen u;
    u[0][5] = 1;
}
