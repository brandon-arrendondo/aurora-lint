/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - An index past a row in a sizeof operand whose type is no variable length array
 *
 * `sizeof` does not evaluate an operand of constant size (C11 6.5.3.4p2):
 * a cast to a pointer to an array of four, or of a macro's size, then
 * dereferenced, or a row of an array of constant rows, reads nothing. Nor
 * is an index of a pointer to a variable length array evaluated when the
 * result is one element. A size that is `sizeof` or `_Alignof` of an
 * operand of constant size is an integer constant expression, whatever
 * object it names, so a cast sized by it has a constant array type.
 */
#define WIDTH 4

int sized(int *p, int n)
{
    int z[2][3] = {{0}};
    int w[2][4];
    int a = (int)sizeof(*(int (*)[4])p + z[0][5]);
    int b = (int)sizeof(((int (*)[WIDTH])p)[z[1][4]]);
    int c = (int)sizeof(w[z[1][3]]);
    int d = (int)sizeof(((int (*)[n])p)[0][z[1][5]]);
    int x = 0;
    int e = (int)sizeof(((int (*)[sizeof x])p)[z[1][6]]);
    int f = (int)sizeof(((int (*)[_Alignof(int)])p)[z[1][7]]);
    return a + b + c + d + e + f + x;
}
