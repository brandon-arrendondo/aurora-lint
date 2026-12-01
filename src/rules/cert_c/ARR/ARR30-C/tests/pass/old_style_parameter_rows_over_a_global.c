/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - An index within the rows of an old-style parameter that shares a global's name
 *
 * An old-style definition declares its parameters in the declaration list
 * between its declarator and its body (C11 6.9.1p6). The parameter `grid`
 * there has rows of eight and hides the file-scope `grid`, whose rows are
 * four long, so `grid[0][6]` is within the parameter's row.
 */
int grid[3][4];

void kr(grid, n)
int grid[][8];
int n;
{
    grid[0][6] = n;
}
