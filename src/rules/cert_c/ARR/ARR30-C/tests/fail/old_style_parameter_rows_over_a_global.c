/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - An index past the rows of an old-style parameter that shares a global's name
 * Expect: count=1
 *
 * An old-style definition declares its parameters in the declaration list
 * between its declarator and its body (C11 6.9.1p6). The parameter `grid`
 * there has rows of four and hides the file-scope `grid`, whose rows are
 * eight long, so `grid[0][6]` is past the parameter's row.
 */
int grid[3][8];

void kr(grid, n)
int grid[][4];
int n;
{
    grid[0][6] = n; /* Expect: here */
}
