/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - Each subscript is bounded by the loop that counts it, however many loops lie between
 *
 * `mat[i][k]` inside `for (i = 0; i < 3; i++) for (k = 0; k < 4; k++)` is
 * bounded on its first subscript by the outer loop and on its second by
 * the inner one. The same holds with braces, with the counters declared
 * in the loops, and through three levels of `cube[p][i][k]`.
 */
int mat[3][4];
int cube[2][3][4];

void counters_declared_before_the_loops(void)
{
    int i, k;
    for (i = 0; i < 3; i++)
        for (k = 0; k < 4; k++)
            mat[i][k] = 0;
}

void loops_with_braces(void)
{
    for (int i = 0; i < 3; i++) {
        for (int k = 0; k < 4; k++) {
            mat[i][k] = 1;
        }
    }
}

void three_levels(void)
{
    for (int p = 0; p < 2; p++)
        for (int i = 0; i < 3; i++)
            for (int k = 0; k < 4; k++)
                cube[p][i][k] = 0;
}
