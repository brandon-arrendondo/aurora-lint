/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - An index past a row, read in a sizeof operand whose type is a variable length array
 * Expect: count=4
 *
 * `sizeof` evaluates an operand whose type is a variable length array
 * (C11 6.5.3.4p2). A cast to a pointer to an array sized by `z[0][5]`, then
 * dereferenced or subscripted, has such a type, so the size in the cast is
 * computed and `z[0][5]` is read past its row of three. A row of `v` is
 * such an array too, `n` long, so the index `v[...]` is given is read, and
 * `z[1][3]` with it; the mask keeps that index within `v`. A size that is
 * `sizeof` of a variable length array is not constant either, so a cast
 * sized by `sizeof v[0]` makes a variable length array type too.
 */
int sized(int *p, int n)
{
    int z[2][3] = {{0}};
    int v[8][n];
    int a = (int)sizeof(*(int (*)[z[0][5]])p); /* Expect: here */
    int b = (int)sizeof(((int (*)[z[1][4]])p)[0]); /* Expect: here */
    int c = (int)sizeof(v[z[1][3] & 7]); /* Expect: here */
    int d = (int)sizeof(((int (*)[sizeof v[0]])p)[z[1][5]]); /* Expect: here */
    return a + b + c + d;
}
