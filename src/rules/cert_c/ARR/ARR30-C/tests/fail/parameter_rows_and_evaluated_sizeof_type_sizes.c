/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - An index past a parameter's row, or past a row read to size a variable length array whose size is evaluated
 * Expect: count=6
 *
 * A parameter declared as an array of rows is a pointer to its first row
 * (C11 6.7.6.3p7), and each row keeps its length: `pa`, `pb` and `pm` have
 * rows of four. The file-scope `grid` has rows of eight, but the parameter
 * of that name in `shadowed` has rows of four. `sizeof` evaluates the size
 * of a variable length array type it is given, also when that `sizeof` is
 * itself part of such a size, and a `_Generic` association that is chosen
 * is evaluated.
 */
typedef int M[3][4];

int grid[3][8];

void rows(int pa[][4], int (*pb)[4], M pm)
{
    pa[0][4] = 1; /* Expect: here */
    pb[1][5] = 1; /* Expect: here */
    pm[2][4] = 1; /* Expect: here */
}

void shadowed(int grid[][4])
{
    grid[0][6] = 1; /* Expect: here */
}

int sized(void)
{
    int z[2][3] = {{0}};
    int a = (int)sizeof(int[sizeof(int[z[0][5]])]); /* Expect: here */
    int b = (int)sizeof(int[_Generic(1, int: z[1][4], default: 2)]); /* Expect: here */
    return a + b;
}
