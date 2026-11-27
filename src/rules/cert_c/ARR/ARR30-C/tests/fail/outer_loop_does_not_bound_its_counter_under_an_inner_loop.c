/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - An outer loop does not bound the subscript it counts
 * Expect: count=4
 *
 * The outer loop runs one past the first dimension; the inner loop writes
 * the outer counter; the middle of three loops runs one past its dimension;
 * and an outer loop bounds a counter the subscript does not use.
 */
int mat[3][4];
int cube[2][3][4];

void outer_runs_past(void)
{
    for (int i = 0; i <= 3; i++)
        for (int k = 0; k < 4; k++)
            mat[i][k] = 0; /* Expect: here */
}

void outer_counter_written_inside(void)
{
    for (int i = 0; i < 3; i++)
        for (int k = 0; k < 4; k++) {
            i = k;
            mat[i][k] = 0; /* Expect: here */
        }
}

void middle_runs_past(void)
{
    for (int p = 0; p < 2; p++)
        for (int i = 0; i < 4; i++)
            for (int k = 0; k < 4; k++)
                cube[p][i][k] = 0; /* Expect: here */
}

void outer_counts_another(int j)
{
    for (int i = 0; i < 3; i++)
        for (int k = 0; k < 4; k++)
            mat[j][k] = i; /* Expect: here */
}
