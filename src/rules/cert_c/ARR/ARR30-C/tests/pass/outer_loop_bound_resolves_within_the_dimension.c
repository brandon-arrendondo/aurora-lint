/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - An outer loop's bound resolves to a value within the dimension it counts
 *
 * The outer loop bounds the first subscript of `mat[3][4]` by a literal, by
 * a macro that is 3, by `<=` a value one below the dimension, and by a
 * local whose value is known to be 3 where the loop tests it.
 */
#define ROWS 3

int mat[3][4];

void literal_bound(void)
{
    for (int i = 0; i < 3; i++)
        for (int k = 0; k < 4; k++)
            mat[i][k] = 0;
}

void macro_bound(void)
{
    for (int i = 0; i < ROWS; i++)
        for (int k = 0; k < 4; k++)
            mat[i][k] = 1;
}

void inclusive_bound(void)
{
    for (int i = 0; i <= 2; i++)
        for (int k = 0; k < 4; k++)
            mat[i][k] = 2;
}

void local_bound(void)
{
    int n = 3;
    for (int i = 0; i < n; i++)
        for (int k = 0; k < 4; k++)
            mat[i][k] = 3;
}
