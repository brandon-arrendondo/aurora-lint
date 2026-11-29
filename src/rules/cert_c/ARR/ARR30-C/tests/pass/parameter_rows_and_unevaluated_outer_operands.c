/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - Parameter rows indexed within bounds, and subscripts no evaluated operand holds
 *
 * Each parameter's rows are four long and the last index is three. A
 * parameter named like the file-scope `grid` does not take its rows of
 * eight, and a plain pointer parameter of that name has no rows at all. A
 * variable length parameter row has no length to check against. Nothing
 * in the operand of `_Alignof`, in the expression operand of `sizeof`, or
 * in a `_Generic` controlling expression is evaluated, even when a
 * variable length array type around it would be.
 */
int grid[3][8];

void rows(int pa[][4], int (*pb)[4])
{
    pa[2][3] = 1;
    pb[0][3] = 1;
    (*pb)[3] = 1;
}

void pointer(int *grid)
{
    grid[6] = 1;
}

void variable(int n, int pv[][n])
{
    pv[0][9] = 1;
}

int unevaluated(void)
{
    int z[2][3] = {{0}};
    int a = (int)_Alignof(int[sizeof(int[z[0][5]])]);
    int b = (int)sizeof(int[_Generic(z[0][5], int: 1, default: 2)]);
    int c = (int)sizeof sizeof(int[z[0][5]]);
    return a + b + c;
}
