#include "chain.h"

void grid(void)
{
    Grid g;
    g[0][4] = 1;
}

void names(void)
{
    Names n;
    n[0][8] = 0;
}

void alias(void)
{
    GridAlias a;
    a[1][5] = 1;
}

void pairs(void)
{
    Pairs p;
    p[4][1][8] = 1;
    p[0][2][7] = 1;
}
