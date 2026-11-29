/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - Each row is sized by the typedef in scope where its object is declared
 *
 * `N` is two rows of eight inside `own_row`, so index 6 is in its row,
 * though the file-scope `N` declared after it has rows of four. Outside
 * the block, `N` is the file-scope type and index 3 is its last element.
 * `sizeof` reads no element of `z`, and `_Alignof` evaluates none of the
 * sizes in the type it is given.
 */
typedef int K[3][4];

void own_row(void)
{
    typedef int N[2][8];
    N n;
    n[0][6] = 1;
    n[1][7] = 1;
}

typedef int N[3][4];

void file_row(void)
{
    N n;
    K k;
    n[2][3] = 1;
    k[2][3] = 1;
}

int unevaluated(void)
{
    int z[2][3] = {{0}};
    int r = sizeof z[0][5];
    int s = _Alignof(int[z[0][5]]);
    return r + s;
}
